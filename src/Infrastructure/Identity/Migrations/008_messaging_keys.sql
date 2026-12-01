-- Storage foundation for messaging identity keys and communication addresses.
-- No application role gains mutation privileges or public endpoints here;
-- key-binding ceremonies, explicit profile allowlists and directory/messaging
-- routes are separate reviewed slices.
CREATE TABLE amdn_identity.identity_key_records (
  tenant_id uuid NOT NULL,
  user_id uuid NOT NULL,
  device_id uuid NOT NULL,
  key_id uuid NOT NULL DEFAULT gen_random_uuid(),
  -- Syntactic versioned profile format only, not a production crypto allowlist.
  profile text COLLATE "C" NOT NULL CHECK(octet_length(profile) BETWEEN 3 AND 64
    AND profile ~ '^[a-z0-9][a-z0-9.-]{0,58}/[1-9][0-9]{0,3}$'),
  -- Public messaging key/package bytes only; never store private or recovery material.
  public_key_bytes bytea NOT NULL CHECK(octet_length(public_key_bytes) BETWEEN 32 AND 4096),
  key_fingerprint bytea NOT NULL CHECK(octet_length(key_fingerprint)=32),
  status text NOT NULL DEFAULT 'active' CHECK(status IN ('active','revoked')),
  record_version bigint NOT NULL DEFAULT 1 CHECK(record_version BETWEEN 1 AND 9007199254740991),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  revoked_at timestamptz,
  PRIMARY KEY(tenant_id,key_id),
  UNIQUE(key_id),
  UNIQUE(key_fingerprint),
  FOREIGN KEY(tenant_id,user_id,device_id) REFERENCES amdn_identity.devices(tenant_id,user_id,device_id),
  CHECK((status='active' AND revoked_at IS NULL) OR (status='revoked' AND revoked_at IS NOT NULL))
);
CREATE UNIQUE INDEX identity_keys_public_key_sha256
  ON amdn_identity.identity_key_records(sha256(public_key_bytes));
CREATE UNIQUE INDEX identity_keys_one_active_owner
  ON amdn_identity.identity_key_records(tenant_id,user_id) WHERE status='active';
CREATE INDEX identity_keys_device
  ON amdn_identity.identity_key_records(tenant_id,user_id,device_id);

CREATE TABLE amdn_identity.communication_addresses (
  address_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  user_id uuid NOT NULL,
  postman_id uuid NOT NULL,
  -- Canonical lowercase ASCII routing address; final A02 normalization/quarantine policy remains open.
  normalized_address text COLLATE "C" NOT NULL CHECK(octet_length(normalized_address) BETWEEN 5 AND 254
    AND normalized_address ~ '^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?@[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$'
    AND normalized_address !~ '\.\.'
    AND split_part(normalized_address,'@',2) !~ '(^|\.)([0-9]+|0x[0-9a-f]*)$'),
  status text NOT NULL DEFAULT 'active' CHECK(status IN ('active','revoked')),
  record_version bigint NOT NULL DEFAULT 1 CHECK(record_version BETWEEN 1 AND 9007199254740991),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  revoked_at timestamptz,
  UNIQUE(normalized_address),
  FOREIGN KEY(tenant_id,user_id,postman_id) REFERENCES amdn_identity.postmen(tenant_id,owner_user_id,postman_id),
  CHECK((status='active' AND revoked_at IS NULL) OR (status='revoked' AND revoked_at IS NOT NULL))
);
CREATE UNIQUE INDEX communication_addresses_one_active_owner
  ON amdn_identity.communication_addresses(tenant_id,user_id) WHERE status='active';

CREATE FUNCTION amdn_identity.preserve_identity_key() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
  IF TG_OP IN ('DELETE','TRUNCATE') THEN
    RAISE EXCEPTION 'Messaging key attribution must be retained' USING ERRCODE='23514';
  ELSIF TG_OP='INSERT' THEN
    IF NEW.status<>'active' THEN RAISE EXCEPTION 'Messaging keys start active' USING ERRCODE='23514'; END IF;
    PERFORM FROM amdn_identity.devices d
      JOIN amdn_identity.users u USING(tenant_id,user_id)
      JOIN amdn_identity.tenants t USING(tenant_id)
      JOIN amdn_identity.memberships m USING(tenant_id,user_id)
      JOIN amdn_identity.postmen p ON p.tenant_id=d.tenant_id AND p.owner_user_id=d.user_id
      WHERE d.tenant_id=NEW.tenant_id AND d.user_id=NEW.user_id AND d.device_id=NEW.device_id
        AND d.status='credential_active' AND u.status='active' AND t.status='active'
        AND m.status='active' AND p.status='active'
      FOR SHARE OF d;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Messaging keys require an active device and owner' USING ERRCODE='23514';
    END IF;
    -- Domain-separated SHA-256 over immutable fixed-width UUIDs, profile and public bytes.
    NEW.key_fingerprint := sha256(
      convert_to('amdn-key-v1|'||NEW.tenant_id::text||'|'||NEW.user_id::text||'|'||NEW.device_id::text||'|'||NEW.profile||'|','UTF8')
      || NEW.public_key_bytes);
    NEW.record_version := 1;
    NEW.created_at := clock_timestamp();
    NEW.updated_at := NEW.created_at;
    NEW.revoked_at := NULL;
    RETURN NEW;
  END IF;
  IF ROW(NEW.tenant_id,NEW.user_id,NEW.device_id,NEW.key_id,NEW.profile,NEW.public_key_bytes,NEW.key_fingerprint,NEW.created_at)
      IS DISTINCT FROM ROW(OLD.tenant_id,OLD.user_id,OLD.device_id,OLD.key_id,OLD.profile,OLD.public_key_bytes,OLD.key_fingerprint,OLD.created_at) THEN
    RAISE EXCEPTION 'Messaging key binding is immutable' USING ERRCODE='23514';
  END IF;
  IF OLD.status='revoked' AND NEW IS DISTINCT FROM OLD THEN
    RAISE EXCEPTION 'Revoked messaging key is immutable' USING ERRCODE='23514';
  END IF;
  NEW.record_version := OLD.record_version;
  NEW.updated_at := OLD.updated_at;
  NEW.revoked_at := OLD.revoked_at;
  IF NEW IS DISTINCT FROM OLD THEN
    IF OLD.record_version=9007199254740991 THEN RAISE EXCEPTION 'Key version limit reached' USING ERRCODE='23514'; END IF;
    NEW.record_version := OLD.record_version+1;
    NEW.updated_at := clock_timestamp();
    IF OLD.status='active' AND NEW.status='revoked' THEN NEW.revoked_at := NEW.updated_at; END IF;
  END IF;
  RETURN NEW;
END $body$;
CREATE TRIGGER preserve_identity_key BEFORE INSERT OR UPDATE OR DELETE ON amdn_identity.identity_key_records
  FOR EACH ROW EXECUTE FUNCTION amdn_identity.preserve_identity_key();
CREATE TRIGGER retain_identity_key BEFORE TRUNCATE ON amdn_identity.identity_key_records
  FOR EACH STATEMENT EXECUTE FUNCTION amdn_identity.preserve_identity_key();

-- Revoking or replacing a device atomically revokes its bound messaging keys in
-- the same transaction without granting ceremony_executor key-table privileges.
CREATE FUNCTION amdn_identity.revoke_device_messaging_keys() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
  UPDATE amdn_identity.identity_key_records
    SET status='revoked'
    WHERE tenant_id=NEW.tenant_id AND user_id=NEW.user_id AND device_id=NEW.device_id AND status='active';
  RETURN NEW;
END $body$;
CREATE TRIGGER revoke_device_messaging_keys AFTER UPDATE OF status ON amdn_identity.devices
  FOR EACH ROW WHEN (OLD.status IS DISTINCT FROM NEW.status AND NEW.status='revoked')
  EXECUTE FUNCTION amdn_identity.revoke_device_messaging_keys();

CREATE FUNCTION amdn_identity.preserve_communication_address() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
  IF TG_OP IN ('DELETE','TRUNCATE') THEN
    RAISE EXCEPTION 'Communication addresses must be retained to prevent reassignment' USING ERRCODE='23514';
  ELSIF TG_OP='INSERT' THEN
    IF NEW.status<>'active' THEN RAISE EXCEPTION 'Communication addresses start active' USING ERRCODE='23514'; END IF;
    PERFORM FROM amdn_identity.postmen p
      JOIN amdn_identity.users u ON u.tenant_id=p.tenant_id AND u.user_id=p.owner_user_id
      JOIN amdn_identity.tenants t ON t.tenant_id=p.tenant_id
      JOIN amdn_identity.memberships m ON m.tenant_id=p.tenant_id AND m.user_id=p.owner_user_id
      WHERE p.tenant_id=NEW.tenant_id AND p.owner_user_id=NEW.user_id AND p.postman_id=NEW.postman_id
        AND p.status='active' AND u.status='active' AND t.status='active' AND m.status='active'
      FOR SHARE OF p;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Communication addresses require an active owner postman' USING ERRCODE='23514';
    END IF;
    NEW.record_version := 1;
    NEW.created_at := clock_timestamp();
    NEW.updated_at := NEW.created_at;
    NEW.revoked_at := NULL;
    RETURN NEW;
  END IF;
  IF ROW(NEW.address_id,NEW.tenant_id,NEW.user_id,NEW.postman_id,NEW.normalized_address,NEW.created_at)
      IS DISTINCT FROM ROW(OLD.address_id,OLD.tenant_id,OLD.user_id,OLD.postman_id,OLD.normalized_address,OLD.created_at) THEN
    RAISE EXCEPTION 'Communication address binding is immutable' USING ERRCODE='23514';
  END IF;
  IF OLD.status='revoked' AND NEW IS DISTINCT FROM OLD THEN
    RAISE EXCEPTION 'Revoked communication address is immutable' USING ERRCODE='23514';
  END IF;
  NEW.record_version := OLD.record_version;
  NEW.updated_at := OLD.updated_at;
  NEW.revoked_at := OLD.revoked_at;
  IF NEW IS DISTINCT FROM OLD THEN
    IF OLD.record_version=9007199254740991 THEN RAISE EXCEPTION 'Address version limit reached' USING ERRCODE='23514'; END IF;
    NEW.record_version := OLD.record_version+1;
    NEW.updated_at := clock_timestamp();
    IF OLD.status='active' AND NEW.status='revoked' THEN NEW.revoked_at := NEW.updated_at; END IF;
  END IF;
  RETURN NEW;
END $body$;
CREATE TRIGGER preserve_communication_address BEFORE INSERT OR UPDATE OR DELETE ON amdn_identity.communication_addresses
  FOR EACH ROW EXECUTE FUNCTION amdn_identity.preserve_communication_address();
CREATE TRIGGER retain_communication_address BEFORE TRUNCATE ON amdn_identity.communication_addresses
  FOR EACH STATEMENT EXECUTE FUNCTION amdn_identity.preserve_communication_address();

ALTER TABLE amdn_identity.identity_key_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE amdn_identity.identity_key_records FORCE ROW LEVEL SECURITY;
ALTER TABLE amdn_identity.communication_addresses ENABLE ROW LEVEL SECURITY;
ALTER TABLE amdn_identity.communication_addresses FORCE ROW LEVEL SECURITY;

CREATE POLICY owner_access ON amdn_identity.identity_key_records TO amdn_identity_owner USING(true) WITH CHECK(true);
CREATE POLICY owner_access ON amdn_identity.communication_addresses TO amdn_identity_owner USING(true) WITH CHECK(true);

CREATE POLICY runtime_scope ON amdn_identity.identity_key_records FOR SELECT TO amdn_identity_runtime
  USING(amdn_identity.active_context(tenant_id,user_id) AND EXISTS(
    SELECT FROM amdn_identity.postmen p WHERE p.tenant_id=identity_key_records.tenant_id AND p.owner_user_id=identity_key_records.user_id AND p.status='active'));
CREATE POLICY runtime_scope ON amdn_identity.communication_addresses FOR SELECT TO amdn_identity_runtime
  USING(amdn_identity.active_context(tenant_id,user_id) AND EXISTS(
    SELECT FROM amdn_identity.postmen p WHERE p.tenant_id=communication_addresses.tenant_id AND p.owner_user_id=communication_addresses.user_id AND p.status='active'));

REVOKE ALL ON amdn_identity.identity_key_records,amdn_identity.communication_addresses
  FROM PUBLIC,amdn_identity_runtime,amdn_identity_provisioner,amdn_identity_enrollment,amdn_identity_ceremony_executor;
REVOKE ALL ON FUNCTION amdn_identity.preserve_identity_key(),
  amdn_identity.revoke_device_messaging_keys(),
  amdn_identity.preserve_communication_address()
  FROM PUBLIC,amdn_identity_runtime,amdn_identity_provisioner,amdn_identity_enrollment,amdn_identity_ceremony_executor;

-- Scoped owner-read metadata only. No application role gains write privileges here.
GRANT SELECT(tenant_id,user_id,device_id,key_id,profile,public_key_bytes,key_fingerprint,status,record_version,created_at,updated_at,revoked_at)
  ON amdn_identity.identity_key_records TO amdn_identity_runtime;
GRANT SELECT(address_id,tenant_id,user_id,postman_id,normalized_address,status,record_version,created_at,updated_at,revoked_at)
  ON amdn_identity.communication_addresses TO amdn_identity_runtime;
