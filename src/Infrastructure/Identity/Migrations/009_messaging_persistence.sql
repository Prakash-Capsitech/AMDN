-- F2.3 encrypted message persistence and transactional outbox.
-- Applied migrations 001-008 remain byte-for-byte unchanged.
-- No Gateway HTTP route or worker delivery handler is enabled here.
ALTER TABLE amdn_identity.identity_key_records
  ADD CONSTRAINT identity_keys_owner_device_unique UNIQUE(tenant_id,user_id,device_id,key_id);

CREATE SCHEMA amdn_messaging AUTHORIZATION amdn_identity_owner;
REVOKE ALL ON SCHEMA amdn_messaging FROM PUBLIC;

CREATE TABLE amdn_messaging.messaging_grants (
  tenant_id uuid NOT NULL,
  user_id uuid NOT NULL,
  postman_id uuid NOT NULL,
  action text COLLATE "C" NOT NULL CHECK(action IN ('message.send','message.status','directory.resolve')),
  status text NOT NULL DEFAULT 'active' CHECK(status IN ('active','revoked')),
  expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),
  version bigint NOT NULL DEFAULT 1 CHECK(version BETWEEN 1 AND 9007199254740991),
  PRIMARY KEY(tenant_id,user_id,action),
  FOREIGN KEY(tenant_id,user_id,postman_id) REFERENCES amdn_identity.postmen(tenant_id,owner_user_id,postman_id)
);

CREATE TABLE amdn_messaging.envelopes (
  tenant_id uuid NOT NULL,
  envelope_id uuid NOT NULL DEFAULT gen_random_uuid(),
  sender_user_id uuid NOT NULL,
  sender_postman_id uuid NOT NULL,
  sender_device_id uuid NOT NULL,
  sender_key_id uuid NOT NULL,
  client_message_id uuid NOT NULL,
  conversation_id uuid NOT NULL,
  recipient_address text COLLATE "C" NOT NULL CHECK(octet_length(recipient_address) BETWEEN 5 AND 254),
  recipient_tenant_id uuid NOT NULL,
  recipient_user_id uuid NOT NULL,
  recipient_postman_id uuid NOT NULL,
  recipient_device_id uuid NOT NULL,
  recipient_key_id uuid NOT NULL,
  envelope_version text COLLATE "C" NOT NULL CHECK(envelope_version='amdn-envelope/1'),
  content_type text COLLATE "C" NOT NULL CHECK(content_type='application/octet-stream'),
  encryption_profile text COLLATE "C" NOT NULL CHECK(octet_length(encryption_profile) BETWEEN 3 AND 64
    AND encryption_profile ~ '^[a-z][a-z0-9-]{0,58}/[1-9][0-9]{0,3}$'),
  -- Opaque sealed ciphertext only; never store plaintext or private keys.
  ciphertext bytea NOT NULL CHECK(octet_length(ciphertext) BETWEEN 1 AND 131072),
  ciphertext_sha256 bytea NOT NULL CHECK(octet_length(ciphertext_sha256)=32),
  client_created_at timestamptz NOT NULL CHECK(isfinite(client_created_at)),
  accepted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),
  current_state text NOT NULL DEFAULT 'ACCEPTED'
    CHECK(current_state IN ('ACCEPTED','QUEUED','INBOX_STORED','DEVICE_ACKED','EXPIRED','FAILED')),
  state_version bigint NOT NULL DEFAULT 1 CHECK(state_version BETWEEN 1 AND 9007199254740991),
  failure_reason text NOT NULL DEFAULT 'none'
    CHECK(failure_reason IN ('none','expired','policy_denied','identity_changed','retry_exhausted','routing_unavailable')),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY(tenant_id,envelope_id),
  UNIQUE(envelope_id),
  UNIQUE(tenant_id,sender_user_id,client_message_id),
  CHECK(client_message_id<>'00000000-0000-0000-0000-000000000000'::uuid
    AND conversation_id<>'00000000-0000-0000-0000-000000000000'::uuid),
  FOREIGN KEY(tenant_id,sender_user_id,sender_postman_id) REFERENCES amdn_identity.postmen(tenant_id,owner_user_id,postman_id),
  FOREIGN KEY(tenant_id,sender_user_id,sender_device_id) REFERENCES amdn_identity.devices(tenant_id,user_id,device_id),
  FOREIGN KEY(tenant_id,sender_user_id,sender_device_id,sender_key_id)
    REFERENCES amdn_identity.identity_key_records(tenant_id,user_id,device_id,key_id),
  FOREIGN KEY(recipient_address) REFERENCES amdn_identity.communication_addresses(normalized_address),
  FOREIGN KEY(recipient_tenant_id,recipient_user_id,recipient_postman_id)
    REFERENCES amdn_identity.postmen(tenant_id,owner_user_id,postman_id),
  FOREIGN KEY(recipient_tenant_id,recipient_user_id,recipient_device_id,recipient_key_id)
    REFERENCES amdn_identity.identity_key_records(tenant_id,user_id,device_id,key_id),
  CHECK(expires_at > accepted_at AND expires_at <= accepted_at + interval '24 hours'),
  CHECK((current_state='EXPIRED' AND failure_reason='expired')
     OR (current_state='FAILED' AND failure_reason IN ('policy_denied','identity_changed','retry_exhausted','routing_unavailable'))
     OR (current_state IN ('ACCEPTED','QUEUED','INBOX_STORED','DEVICE_ACKED') AND failure_reason='none'))
);
CREATE INDEX envelopes_sender_created ON amdn_messaging.envelopes(tenant_id,sender_user_id,accepted_at DESC);

CREATE TABLE amdn_messaging.delivery_events (
  tenant_id uuid NOT NULL,
  envelope_id uuid NOT NULL,
  state_version bigint NOT NULL CHECK(state_version BETWEEN 1 AND 9007199254740991),
  from_state text CHECK(from_state IS NULL OR from_state IN ('ACCEPTED','QUEUED','INBOX_STORED','DEVICE_ACKED','EXPIRED','FAILED')),
  to_state text NOT NULL CHECK(to_state IN ('ACCEPTED','QUEUED','INBOX_STORED','DEVICE_ACKED','EXPIRED','FAILED')),
  reason text NOT NULL DEFAULT 'none'
    CHECK(reason IN ('none','expired','policy_denied','identity_changed','retry_exhausted','routing_unavailable')),
  occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY(tenant_id,envelope_id,state_version),
  FOREIGN KEY(tenant_id,envelope_id) REFERENCES amdn_messaging.envelopes(tenant_id,envelope_id),
  CHECK((state_version=1 AND from_state IS NULL AND to_state='ACCEPTED' AND reason='none')
     OR (state_version>1 AND from_state IS NOT NULL AND (
          (from_state='ACCEPTED' AND to_state IN ('QUEUED','INBOX_STORED','EXPIRED','FAILED'))
       OR (from_state='QUEUED' AND to_state IN ('INBOX_STORED','EXPIRED','FAILED'))
       OR (from_state='INBOX_STORED' AND to_state IN ('DEVICE_ACKED','EXPIRED'))))),
  CHECK((to_state='EXPIRED' AND reason='expired')
     OR (to_state='FAILED' AND reason IN ('policy_denied','identity_changed','retry_exhausted','routing_unavailable'))
     OR (to_state IN ('ACCEPTED','QUEUED','INBOX_STORED','DEVICE_ACKED') AND reason='none'))
);

-- Transactional outbox carries only immutable IDs and minimal routing references; never ciphertext.
CREATE TABLE amdn_messaging.outbox_events (
  event_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  sender_user_id uuid NOT NULL,
  envelope_id uuid NOT NULL,
  event_type text COLLATE "C" NOT NULL DEFAULT 'envelope.accepted' CHECK(event_type='envelope.accepted'),
  aggregate_version bigint NOT NULL DEFAULT 1 CHECK(aggregate_version BETWEEN 1 AND 9007199254740991),
  recipient_tenant_id uuid NOT NULL,
  recipient_user_id uuid NOT NULL,
  recipient_device_id uuid NOT NULL,
  recipient_key_id uuid NOT NULL,
  status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','published')),
  attempts integer NOT NULL DEFAULT 0 CHECK(attempts >= 0),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  published_at timestamptz,
  UNIQUE(tenant_id,envelope_id,event_type,aggregate_version),
  FOREIGN KEY(tenant_id,envelope_id) REFERENCES amdn_messaging.envelopes(tenant_id,envelope_id),
  CHECK((status='pending' AND published_at IS NULL) OR (status='published' AND published_at IS NOT NULL))
);
CREATE INDEX outbox_pending ON amdn_messaging.outbox_events(created_at) WHERE status='pending';

CREATE TABLE amdn_messaging.message_commands (
  tenant_id uuid NOT NULL,
  user_id uuid NOT NULL,
  operation text COLLATE "C" NOT NULL CHECK(operation='message.send'),
  idempotency_key text COLLATE "C" NOT NULL CHECK(octet_length(idempotency_key) BETWEEN 16 AND 128 AND idempotency_key !~ '[^!-~]'),
  request_digest bytea NOT NULL CHECK(octet_length(request_digest)=32),
  envelope_id uuid NOT NULL,
  accepted_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY(tenant_id,user_id,operation,idempotency_key),
  FOREIGN KEY(tenant_id,envelope_id) REFERENCES amdn_messaging.envelopes(tenant_id,envelope_id)
);

CREATE FUNCTION amdn_messaging.preserve_grant() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
  IF TG_OP IN ('DELETE','TRUNCATE') THEN
    RAISE EXCEPTION 'Messaging grant attribution is retained' USING ERRCODE='23514';
  END IF;
  IF ROW(NEW.tenant_id,NEW.user_id,NEW.postman_id,NEW.action) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.user_id,OLD.postman_id,OLD.action)
    OR (OLD.status='revoked' AND NEW IS DISTINCT FROM OLD) THEN
    RAISE EXCEPTION 'Immutable grant identity or terminal grant' USING ERRCODE='23514';
  END IF;
  NEW.version := OLD.version;
  IF NEW IS DISTINCT FROM OLD THEN
    IF OLD.version=9007199254740991 THEN RAISE EXCEPTION 'Grant version limit reached' USING ERRCODE='23514'; END IF;
    NEW.version := OLD.version+1;
  END IF;
  RETURN NEW;
END $body$;
CREATE TRIGGER preserve_grant BEFORE UPDATE OR DELETE ON amdn_messaging.messaging_grants
  FOR EACH ROW EXECUTE FUNCTION amdn_messaging.preserve_grant();
CREATE TRIGGER retain_grant BEFORE TRUNCATE ON amdn_messaging.messaging_grants
  FOR EACH STATEMENT EXECUTE FUNCTION amdn_messaging.preserve_grant();

CREATE FUNCTION amdn_messaging.preserve_envelope() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
  IF TG_OP IN ('DELETE','TRUNCATE') THEN
    RAISE EXCEPTION 'Accepted envelopes are retained' USING ERRCODE='23514';
  ELSIF TG_OP='INSERT' THEN
    IF NEW.current_state IS DISTINCT FROM 'ACCEPTED' OR NEW.failure_reason IS DISTINCT FROM 'none' THEN
      RAISE EXCEPTION 'Envelopes start ACCEPTED' USING ERRCODE='23514';
    END IF;
    NEW.ciphertext_sha256 := sha256(NEW.ciphertext);
    NEW.state_version := 1;
    NEW.updated_at := NEW.accepted_at;
    RETURN NEW;
  END IF;
  IF ROW(NEW.tenant_id,NEW.envelope_id,NEW.sender_user_id,NEW.sender_postman_id,NEW.sender_device_id,NEW.sender_key_id,
      NEW.client_message_id,NEW.conversation_id,NEW.recipient_address,NEW.recipient_tenant_id,NEW.recipient_user_id,
      NEW.recipient_postman_id,NEW.recipient_device_id,NEW.recipient_key_id,NEW.envelope_version,NEW.content_type,
      NEW.encryption_profile,NEW.ciphertext,NEW.ciphertext_sha256,NEW.client_created_at,NEW.accepted_at,NEW.expires_at)
    IS DISTINCT FROM ROW(OLD.tenant_id,OLD.envelope_id,OLD.sender_user_id,OLD.sender_postman_id,OLD.sender_device_id,OLD.sender_key_id,
      OLD.client_message_id,OLD.conversation_id,OLD.recipient_address,OLD.recipient_tenant_id,OLD.recipient_user_id,
      OLD.recipient_postman_id,OLD.recipient_device_id,OLD.recipient_key_id,OLD.envelope_version,OLD.content_type,
      OLD.encryption_profile,OLD.ciphertext,OLD.ciphertext_sha256,OLD.client_created_at,OLD.accepted_at,OLD.expires_at) THEN
    RAISE EXCEPTION 'Envelope payload and routing snapshot are immutable' USING ERRCODE='23514';
  END IF;
  IF OLD.current_state IN ('DEVICE_ACKED','EXPIRED','FAILED') AND NEW IS DISTINCT FROM OLD THEN
    RAISE EXCEPTION 'Terminal envelope state is immutable' USING ERRCODE='23514';
  END IF;
  IF NEW IS DISTINCT FROM OLD THEN
    IF OLD.state_version=9007199254740991
      OR NEW.state_version IS DISTINCT FROM OLD.state_version+1
      OR NEW.updated_at IS NULL OR NEW.updated_at < OLD.updated_at
      OR NOT coalesce(
           (OLD.current_state='ACCEPTED' AND NEW.current_state IN ('QUEUED','INBOX_STORED','EXPIRED','FAILED'))
        OR (OLD.current_state='QUEUED' AND NEW.current_state IN ('INBOX_STORED','EXPIRED','FAILED'))
        OR (OLD.current_state='INBOX_STORED' AND NEW.current_state IN ('DEVICE_ACKED','EXPIRED')),
        false) THEN
      RAISE EXCEPTION 'Invalid envelope state transition' USING ERRCODE='23514';
    END IF;
  END IF;
  RETURN NEW;
END $body$;
CREATE TRIGGER preserve_envelope BEFORE INSERT OR UPDATE OR DELETE ON amdn_messaging.envelopes
  FOR EACH ROW EXECUTE FUNCTION amdn_messaging.preserve_envelope();
CREATE TRIGGER retain_envelope BEFORE TRUNCATE ON amdn_messaging.envelopes
  FOR EACH STATEMENT EXECUTE FUNCTION amdn_messaging.preserve_envelope();

CREATE FUNCTION amdn_messaging.preserve_append_only() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
  RAISE EXCEPTION 'Append-only messaging record cannot be modified or deleted' USING ERRCODE='23514';
END $body$;
CREATE TRIGGER preserve_delivery_events BEFORE UPDATE OR DELETE ON amdn_messaging.delivery_events
  FOR EACH ROW EXECUTE FUNCTION amdn_messaging.preserve_append_only();
CREATE TRIGGER retain_delivery_events BEFORE TRUNCATE ON amdn_messaging.delivery_events
  FOR EACH STATEMENT EXECUTE FUNCTION amdn_messaging.preserve_append_only();
CREATE TRIGGER preserve_message_commands BEFORE UPDATE OR DELETE ON amdn_messaging.message_commands
  FOR EACH ROW EXECUTE FUNCTION amdn_messaging.preserve_append_only();
CREATE TRIGGER retain_message_commands BEFORE TRUNCATE ON amdn_messaging.message_commands
  FOR EACH STATEMENT EXECUTE FUNCTION amdn_messaging.preserve_append_only();

CREATE FUNCTION amdn_messaging.preserve_outbox() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
  IF TG_OP IN ('DELETE','TRUNCATE') THEN
    RAISE EXCEPTION 'Outbox events are retained' USING ERRCODE='23514';
  END IF;
  IF ROW(NEW.event_id,NEW.tenant_id,NEW.sender_user_id,NEW.envelope_id,NEW.event_type,NEW.aggregate_version,
      NEW.recipient_tenant_id,NEW.recipient_user_id,NEW.recipient_device_id,NEW.recipient_key_id,NEW.created_at)
    IS DISTINCT FROM ROW(OLD.event_id,OLD.tenant_id,OLD.sender_user_id,OLD.envelope_id,OLD.event_type,OLD.aggregate_version,
      OLD.recipient_tenant_id,OLD.recipient_user_id,OLD.recipient_device_id,OLD.recipient_key_id,OLD.created_at) THEN
    RAISE EXCEPTION 'Outbox routing reference is immutable' USING ERRCODE='23514';
  END IF;
  IF OLD.status='published' AND NEW IS DISTINCT FROM OLD THEN
    RAISE EXCEPTION 'Published outbox event is immutable' USING ERRCODE='23514';
  END IF;
  IF NEW.attempts IS NULL OR NEW.attempts < OLD.attempts THEN
    RAISE EXCEPTION 'Outbox attempts cannot decrease' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END $body$;
CREATE TRIGGER preserve_outbox BEFORE UPDATE OR DELETE ON amdn_messaging.outbox_events
  FOR EACH ROW EXECUTE FUNCTION amdn_messaging.preserve_outbox();
CREATE TRIGGER retain_outbox BEFORE TRUNCATE ON amdn_messaging.outbox_events
  FOR EACH STATEMENT EXECUTE FUNCTION amdn_messaging.preserve_outbox();

-- Enable and force RLS on every messaging table.
DO $rls$
DECLARE tab text;
BEGIN
  FOREACH tab IN ARRAY ARRAY['messaging_grants','envelopes','delivery_events','outbox_events','message_commands'] LOOP
    EXECUTE format('ALTER TABLE amdn_messaging.%I ENABLE ROW LEVEL SECURITY', tab);
    EXECUTE format('ALTER TABLE amdn_messaging.%I FORCE ROW LEVEL SECURITY', tab);
    EXECUTE format('CREATE POLICY owner_access ON amdn_messaging.%I TO amdn_identity_owner USING(true) WITH CHECK(true)', tab);
  END LOOP;
END $rls$;

CREATE POLICY executor_scope ON amdn_messaging.messaging_grants TO amdn_messaging_executor
  USING(amdn_identity.active_context(tenant_id,user_id));
CREATE POLICY executor_scope ON amdn_messaging.envelopes TO amdn_messaging_executor
  USING(amdn_identity.active_context(tenant_id,sender_user_id))
  WITH CHECK(amdn_identity.active_context(tenant_id,sender_user_id));
CREATE POLICY executor_scope ON amdn_messaging.delivery_events TO amdn_messaging_executor
  USING(EXISTS(SELECT FROM amdn_messaging.envelopes e WHERE e.tenant_id=delivery_events.tenant_id AND e.envelope_id=delivery_events.envelope_id))
  WITH CHECK(EXISTS(SELECT FROM amdn_messaging.envelopes e WHERE e.tenant_id=delivery_events.tenant_id AND e.envelope_id=delivery_events.envelope_id));
CREATE POLICY executor_scope ON amdn_messaging.outbox_events TO amdn_messaging_executor
  USING(amdn_identity.active_context(tenant_id,sender_user_id))
  WITH CHECK(amdn_identity.active_context(tenant_id,sender_user_id));
CREATE POLICY executor_scope ON amdn_messaging.message_commands TO amdn_messaging_executor
  USING(amdn_identity.active_context(tenant_id,user_id))
  WITH CHECK(amdn_identity.active_context(tenant_id,user_id));

-- Narrow owner-defined helper to establish transaction-local sender context before scoped RLS runs.
CREATE FUNCTION amdn_messaging.messaging_context(p_tenant uuid,p_issuer text,p_subject text)
RETURNS TABLE(user_id uuid,postman_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
DECLARE v_user uuid; v_postman uuid;
BEGIN
  PERFORM set_config('amdn.tenant_id','',true),set_config('amdn.user_id','',true),
    set_config('amdn.issuer','',true),set_config('amdn.subject','',true);
  SELECT m.user_id,p.postman_id INTO v_user,v_postman
  FROM amdn_identity.memberships m
  JOIN amdn_identity.users u USING(tenant_id,user_id)
  JOIN amdn_identity.tenants t USING(tenant_id)
  JOIN amdn_identity.postmen p ON p.tenant_id=m.tenant_id AND p.owner_user_id=m.user_id
  WHERE m.tenant_id=p_tenant AND m.issuer=p_issuer AND m.subject=p_subject
    AND m.status='active' AND u.status='active' AND t.status='active' AND p.status='active'
  FOR SHARE OF t,u,m,p;
  IF NOT FOUND THEN RETURN; END IF;
  PERFORM set_config('amdn.tenant_id',p_tenant::text,true),set_config('amdn.user_id',v_user::text,true),
    set_config('amdn.issuer',p_issuer,true),set_config('amdn.subject',p_subject,true);
  RETURN QUERY SELECT v_user,v_postman;
END $body$;

-- Narrow owner-defined helper to lock the active sender device and bound messaging key FOR SHARE.
CREATE FUNCTION amdn_messaging.lock_sender_key(p_tenant uuid,p_user uuid)
RETURNS TABLE(device_id uuid,key_id uuid)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
  SELECT d.device_id,k.key_id
  FROM amdn_identity.devices d
  JOIN amdn_identity.identity_key_records k
    ON k.tenant_id=d.tenant_id AND k.user_id=d.user_id AND k.device_id=d.device_id
  WHERE d.tenant_id=p_tenant AND d.user_id=p_user
    AND amdn_identity.active_context(d.tenant_id,d.user_id)
    AND d.status='credential_active' AND k.status='active'
  FOR SHARE OF d,k;
$body$;

-- Narrow owner-defined exact-address lookup returning only public routing/key snapshot fields.
-- Never enumerates users or exposes private tables to amdn_messaging_executor.
CREATE FUNCTION amdn_messaging.resolve_recipient_snapshot(p_address text)
RETURNS TABLE(
  tenant_id uuid,user_id uuid,postman_id uuid,device_id uuid,key_id uuid,
  identity_version bigint,profile text,public_key_bytes bytea
)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
  SELECT a.tenant_id,a.user_id,a.postman_id,d.device_id,k.key_id,
         u.identity_version,k.profile,k.public_key_bytes
  FROM amdn_identity.communication_addresses a
  JOIN amdn_identity.tenants t ON t.tenant_id=a.tenant_id
  JOIN amdn_identity.users u ON u.tenant_id=a.tenant_id AND u.user_id=a.user_id
  JOIN amdn_identity.memberships m ON m.tenant_id=a.tenant_id AND m.user_id=a.user_id
  JOIN amdn_identity.postmen p ON p.tenant_id=a.tenant_id AND p.owner_user_id=a.user_id AND p.postman_id=a.postman_id
  JOIN amdn_identity.devices d ON d.tenant_id=a.tenant_id AND d.user_id=a.user_id AND d.status='credential_active'
  JOIN amdn_identity.identity_key_records k ON k.tenant_id=a.tenant_id AND k.user_id=a.user_id AND k.device_id=d.device_id AND k.status='active'
  WHERE a.normalized_address=p_address AND a.status='active'
    AND t.status='active' AND u.status='active' AND m.status='active' AND p.status='active' AND p.receive_enabled
  FOR SHARE OF a,t,u,m,p,d,k;
$body$;

-- Executor privileges (non-owner, non-BYPASSRLS, no DELETE/TRUNCATE, no grant mutation, no amdn_identity table access).
GRANT USAGE ON SCHEMA amdn_identity,amdn_messaging TO amdn_messaging_executor;
GRANT USAGE ON SCHEMA amdn_messaging TO amdn_messaging_app;
GRANT EXECUTE ON FUNCTION amdn_identity.active_context(uuid,uuid),
  amdn_messaging.messaging_context(uuid,text,text),
  amdn_messaging.lock_sender_key(uuid,uuid),
  amdn_messaging.resolve_recipient_snapshot(text) TO amdn_messaging_executor;
GRANT SELECT ON amdn_messaging.messaging_grants,amdn_messaging.envelopes,amdn_messaging.delivery_events,
  amdn_messaging.outbox_events,amdn_messaging.message_commands TO amdn_messaging_executor;
GRANT INSERT ON amdn_messaging.envelopes,amdn_messaging.delivery_events,amdn_messaging.outbox_events,
  amdn_messaging.message_commands TO amdn_messaging_executor;
-- Row-locking SELECT FOR UPDATE/SHARE on messaging_grants requires column UPDATE privilege on the locked identity key only;
-- preserve_grant keeps identity columns immutable.
GRANT UPDATE(tenant_id) ON amdn_messaging.messaging_grants TO amdn_messaging_executor;

-- Execute-only application entry functions owned by amdn_messaging_executor.
CREATE FUNCTION amdn_messaging.submit_message(
  p_tenant uuid,p_issuer text,p_subject text,p_idempotency_key text,p_request_digest bytea,
  p_client_message_id uuid,p_conversation_id uuid,
  p_recipient_address text,p_expected_device_id uuid,p_expected_key_id uuid,
  p_envelope_version text,p_content_type text,p_encryption_profile text,
  p_ciphertext bytea,p_client_created_at timestamptz,p_expires_at timestamptz
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
DECLARE
  v_ctx record;
  v_sender_device uuid;
  v_sender_key uuid;
  v_cmd amdn_messaging.message_commands;
  v_rec record;
  v_now timestamptz;
  v_envelope_id uuid;
BEGIN
  IF p_tenant IS NULL OR p_tenant='00000000-0000-0000-0000-000000000000'::uuid
    OR p_issuer IS NULL OR p_subject IS NULL
    OR p_idempotency_key IS NULL OR octet_length(p_idempotency_key) NOT BETWEEN 16 AND 128 OR p_idempotency_key ~ '[^!-~]'
    OR p_request_digest IS NULL OR octet_length(p_request_digest)<>32
    OR p_client_message_id IS NULL OR p_client_message_id='00000000-0000-0000-0000-000000000000'::uuid
    OR p_conversation_id IS NULL OR p_conversation_id='00000000-0000-0000-0000-000000000000'::uuid
    OR p_recipient_address IS NULL OR octet_length(p_recipient_address) NOT BETWEEN 5 AND 254
    OR p_expected_device_id IS NULL OR p_expected_device_id='00000000-0000-0000-0000-000000000000'::uuid
    OR p_expected_key_id IS NULL OR p_expected_key_id='00000000-0000-0000-0000-000000000000'::uuid
    OR p_envelope_version IS DISTINCT FROM 'amdn-envelope/1' OR p_content_type IS DISTINCT FROM 'application/octet-stream'
    OR p_encryption_profile IS NULL OR octet_length(p_encryption_profile) NOT BETWEEN 3 AND 64
    OR p_encryption_profile !~ '^[a-z][a-z0-9-]{0,58}/[1-9][0-9]{0,3}$'
    OR p_ciphertext IS NULL OR octet_length(p_ciphertext) NOT BETWEEN 1 AND 131072
    OR p_client_created_at IS NULL OR NOT isfinite(p_client_created_at)
    OR p_expires_at IS NULL OR NOT isfinite(p_expires_at) THEN
    RETURN jsonb_build_object('outcome','invalid_request');
  END IF;

  SELECT * INTO v_ctx FROM amdn_messaging.messaging_context(p_tenant,p_issuer,p_subject);
  IF NOT FOUND THEN RETURN jsonb_build_object('outcome','not_found'); END IF;

  -- Lock current sender grant to serialize grant revocation and concurrent idempotency checks.
  PERFORM FROM amdn_messaging.messaging_grants
    WHERE tenant_id=p_tenant AND user_id=v_ctx.user_id AND postman_id=v_ctx.postman_id
      AND action='message.send' AND status='active' AND expires_at>clock_timestamp()
    FOR UPDATE;
  IF NOT FOUND THEN RETURN jsonb_build_object('outcome','forbidden'); END IF;

  -- Require current active enrolled device AND active bound messaging key for the sender, locked FOR SHARE.
  SELECT k.device_id,k.key_id INTO v_sender_device,v_sender_key
  FROM amdn_messaging.lock_sender_key(p_tenant,v_ctx.user_id) k;
  IF NOT FOUND THEN RETURN jsonb_build_object('outcome','forbidden'); END IF;

  -- Exact-byte idempotency check (after re-verifying current sender authorization).
  SELECT * INTO v_cmd FROM amdn_messaging.message_commands
    WHERE tenant_id=p_tenant AND user_id=v_ctx.user_id
      AND operation='message.send' AND idempotency_key=p_idempotency_key;
  IF FOUND THEN
    IF v_cmd.request_digest<>p_request_digest THEN
      RETURN jsonb_build_object('outcome','conflict');
    END IF;
    RETURN jsonb_build_object('outcome','ok','replayed',true,
      'envelope_id',v_cmd.envelope_id,'state','ACCEPTED','accepted_at',v_cmd.accepted_at);
  END IF;

  -- Resolve and verify recipient address, receive policy and expected immutable device/key snapshot.
  SELECT * INTO v_rec FROM amdn_messaging.resolve_recipient_snapshot(p_recipient_address);
  IF NOT FOUND THEN RETURN jsonb_build_object('outcome','not_found'); END IF;
  IF v_rec.device_id<>p_expected_device_id OR v_rec.key_id<>p_expected_key_id
    OR v_rec.profile<>p_encryption_profile THEN
    RETURN jsonb_build_object('outcome','conflict');
  END IF;

  v_now := clock_timestamp();
  IF p_expires_at <= v_now OR p_expires_at > v_now + interval '24 hours' THEN
    RETURN jsonb_build_object('outcome','invalid_request');
  END IF;

  -- Atomic commit of envelope, initial ACCEPTED event, outbox row and idempotency record.
  BEGIN
    INSERT INTO amdn_messaging.envelopes(
      tenant_id,sender_user_id,sender_postman_id,sender_device_id,sender_key_id,
      client_message_id,conversation_id,
      recipient_address,recipient_tenant_id,recipient_user_id,recipient_postman_id,
      recipient_device_id,recipient_key_id,
      envelope_version,content_type,encryption_profile,ciphertext,ciphertext_sha256,
      client_created_at,accepted_at,expires_at)
    VALUES(
      p_tenant,v_ctx.user_id,v_ctx.postman_id,v_sender_device,v_sender_key,
      p_client_message_id,p_conversation_id,
      p_recipient_address,v_rec.tenant_id,v_rec.user_id,v_rec.postman_id,
      v_rec.device_id,v_rec.key_id,
      p_envelope_version,p_content_type,p_encryption_profile,p_ciphertext,sha256(p_ciphertext),
      p_client_created_at,v_now,p_expires_at)
    RETURNING envelope_id INTO v_envelope_id;
  EXCEPTION WHEN unique_violation THEN
    RETURN jsonb_build_object('outcome','conflict');
  END;

  INSERT INTO amdn_messaging.delivery_events(tenant_id,envelope_id,state_version,from_state,to_state,reason,occurred_at)
    VALUES(p_tenant,v_envelope_id,1,NULL,'ACCEPTED','none',v_now);

  INSERT INTO amdn_messaging.outbox_events(
    tenant_id,sender_user_id,envelope_id,event_type,aggregate_version,
    recipient_tenant_id,recipient_user_id,recipient_device_id,recipient_key_id,created_at)
  VALUES(
    p_tenant,v_ctx.user_id,v_envelope_id,'envelope.accepted',1,
    v_rec.tenant_id,v_rec.user_id,v_rec.device_id,v_rec.key_id,v_now);

  INSERT INTO amdn_messaging.message_commands(
    tenant_id,user_id,operation,idempotency_key,request_digest,envelope_id,accepted_at,created_at)
  VALUES(
    p_tenant,v_ctx.user_id,'message.send',p_idempotency_key,p_request_digest,v_envelope_id,v_now,v_now);

  RETURN jsonb_build_object('outcome','ok','replayed',false,
    'envelope_id',v_envelope_id,'state','ACCEPTED','accepted_at',v_now);
END $body$;

CREATE FUNCTION amdn_messaging.read_message_status(
  p_tenant uuid,p_issuer text,p_subject text,p_envelope_id uuid
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
DECLARE
  v_ctx record;
  v_env amdn_messaging.envelopes;
BEGIN
  IF p_tenant IS NULL OR p_tenant='00000000-0000-0000-0000-000000000000'::uuid
    OR p_issuer IS NULL OR p_subject IS NULL
    OR p_envelope_id IS NULL OR p_envelope_id='00000000-0000-0000-0000-000000000000'::uuid THEN
    RETURN jsonb_build_object('outcome','invalid_request');
  END IF;
  SELECT * INTO v_ctx FROM amdn_messaging.messaging_context(p_tenant,p_issuer,p_subject);
  IF NOT FOUND THEN RETURN jsonb_build_object('outcome','not_found'); END IF;

  PERFORM FROM amdn_messaging.messaging_grants
    WHERE tenant_id=p_tenant AND user_id=v_ctx.user_id AND postman_id=v_ctx.postman_id
      AND action='message.status' AND status='active' AND expires_at>clock_timestamp()
    FOR SHARE;
  IF NOT FOUND THEN RETURN jsonb_build_object('outcome','forbidden'); END IF;

  SELECT * INTO v_env FROM amdn_messaging.envelopes
    WHERE tenant_id=p_tenant AND sender_user_id=v_ctx.user_id AND envelope_id=p_envelope_id;
  IF NOT FOUND THEN RETURN jsonb_build_object('outcome','not_found'); END IF;

  RETURN jsonb_build_object(
    'outcome','ok',
    'envelope_id',v_env.envelope_id,
    'state',v_env.current_state,
    'state_version',v_env.state_version,
    'accepted_at',v_env.accepted_at,
    'updated_at',v_env.updated_at,
    'delivered',v_env.current_state='DEVICE_ACKED',
    'reason',v_env.failure_reason);
END $body$;

CREATE FUNCTION amdn_messaging.resolve_directory(
  p_tenant uuid,p_issuer text,p_subject text,p_address text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
DECLARE
  v_ctx record;
  v_rec record;
BEGIN
  IF p_tenant IS NULL OR p_tenant='00000000-0000-0000-0000-000000000000'::uuid
    OR p_issuer IS NULL OR p_subject IS NULL
    OR p_address IS NULL OR octet_length(p_address) NOT BETWEEN 5 AND 254
    OR p_address !~ '^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?@[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$'
    OR p_address ~ '\.\.'
    OR split_part(p_address,'@',2) ~ '(^|\.)([0-9]+|0x[0-9a-f]*)$' THEN
    RETURN jsonb_build_object('outcome','invalid_request');
  END IF;
  SELECT * INTO v_ctx FROM amdn_messaging.messaging_context(p_tenant,p_issuer,p_subject);
  IF NOT FOUND THEN RETURN jsonb_build_object('outcome','not_found'); END IF;

  PERFORM FROM amdn_messaging.messaging_grants
    WHERE tenant_id=p_tenant AND user_id=v_ctx.user_id AND postman_id=v_ctx.postman_id
      AND action='directory.resolve' AND status='active' AND expires_at>clock_timestamp()
    FOR SHARE;
  IF NOT FOUND THEN RETURN jsonb_build_object('outcome','forbidden'); END IF;

  SELECT * INTO v_rec FROM amdn_messaging.resolve_recipient_snapshot(p_address);
  -- Unknown, inactive and non-receiving recipients share 404 to reduce directory enumeration.
  IF NOT FOUND THEN
    RETURN jsonb_build_object('outcome','not_found');
  END IF;

  RETURN jsonb_build_object(
    'outcome','ok',
    'address',p_address,
    'tenant_id',v_rec.tenant_id,
    'user_id',v_rec.user_id,
    'postman_id',v_rec.postman_id,
    'device_id',v_rec.device_id,
    'key_id',v_rec.key_id,
    'identity_version',v_rec.identity_version,
    'encryption_profile',v_rec.profile,
    'public_key_hex',encode(v_rec.public_key_bytes,'hex'));
END $body$;

REVOKE ALL ON ALL TABLES IN SCHEMA amdn_messaging
  FROM PUBLIC,amdn_identity_runtime,amdn_identity_provisioner,amdn_identity_enrollment,amdn_identity_ceremony_executor,amdn_messaging_app;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA amdn_messaging
  FROM PUBLIC,amdn_identity_runtime,amdn_identity_provisioner,amdn_identity_enrollment,amdn_identity_ceremony_executor,amdn_messaging_app;
GRANT EXECUTE ON FUNCTION amdn_messaging.messaging_context(uuid,text,text),
  amdn_messaging.lock_sender_key(uuid,uuid),
  amdn_messaging.resolve_recipient_snapshot(text) TO amdn_messaging_executor;

-- Atomic ownership transfer of the three application entry functions to amdn_messaging_executor.
GRANT CREATE ON SCHEMA amdn_messaging TO amdn_messaging_executor;
ALTER FUNCTION amdn_messaging.submit_message(uuid,text,text,text,bytea,uuid,uuid,text,uuid,uuid,text,text,text,bytea,timestamptz,timestamptz) OWNER TO amdn_messaging_executor;
ALTER FUNCTION amdn_messaging.read_message_status(uuid,text,text,uuid) OWNER TO amdn_messaging_executor;
ALTER FUNCTION amdn_messaging.resolve_directory(uuid,text,text,text) OWNER TO amdn_messaging_executor;
REVOKE CREATE ON SCHEMA amdn_messaging FROM amdn_messaging_executor;
SET LOCAL ROLE amdn_messaging_executor;
GRANT EXECUTE ON FUNCTION
  amdn_messaging.submit_message(uuid,text,text,text,bytea,uuid,uuid,text,uuid,uuid,text,text,text,bytea,timestamptz,timestamptz),
  amdn_messaging.read_message_status(uuid,text,text,uuid),
  amdn_messaging.resolve_directory(uuid,text,text,text)
  TO amdn_messaging_app,amdn_identity_owner;
SET LOCAL ROLE amdn_identity_owner;
