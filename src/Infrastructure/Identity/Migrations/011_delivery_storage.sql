-- F3.1 durable delivery storage, processed-event deduplication and worker execution boundary.
-- Applied migrations 001-010 remain byte-for-byte unchanged.
-- No Gateway inbox/ack HTTP route or running worker relay loop is enabled here.
CREATE SCHEMA amdn_delivery AUTHORIZATION amdn_identity_owner;
REVOKE ALL ON SCHEMA amdn_delivery FROM PUBLIC;

-- Recipient-scoped durable inbox deliveries carrying opaque sealed ciphertext only.
CREATE TABLE amdn_messaging.inbox_deliveries (
  tenant_id uuid NOT NULL,
  delivery_id uuid NOT NULL DEFAULT gen_random_uuid(),
  recipient_user_id uuid NOT NULL,
  recipient_postman_id uuid NOT NULL,
  recipient_device_id uuid NOT NULL,
  recipient_key_id uuid NOT NULL,
  sender_tenant_id uuid NOT NULL,
  sender_user_id uuid NOT NULL,
  sender_postman_id uuid NOT NULL,
  sender_device_id uuid NOT NULL,
  sender_key_id uuid NOT NULL,
  envelope_id uuid NOT NULL,
  client_message_id uuid NOT NULL,
  conversation_id uuid NOT NULL,
  recipient_address text COLLATE "C" NOT NULL CHECK(octet_length(recipient_address) BETWEEN 5 AND 254),
  envelope_version text COLLATE "C" NOT NULL CHECK(envelope_version='amdn-envelope/1'),
  content_type text COLLATE "C" NOT NULL CHECK(content_type='application/octet-stream'),
  encryption_profile text COLLATE "C" NOT NULL CHECK(octet_length(encryption_profile) BETWEEN 3 AND 64
    AND encryption_profile ~ '^[a-z][a-z0-9-]{0,58}/[1-9][0-9]{0,3}$'),
  ciphertext bytea NOT NULL CHECK(octet_length(ciphertext) BETWEEN 1 AND 131072),
  ciphertext_sha256 bytea NOT NULL CHECK(octet_length(ciphertext_sha256)=32),
  client_created_at timestamptz NOT NULL CHECK(isfinite(client_created_at)),
  accepted_at timestamptz NOT NULL CHECK(isfinite(accepted_at)),
  expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),
  stored_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  state text NOT NULL DEFAULT 'INBOX_STORED' CHECK(state IN ('INBOX_STORED','DEVICE_ACKED','EXPIRED')),
  state_version bigint NOT NULL DEFAULT 1 CHECK(state_version BETWEEN 1 AND 9007199254740991),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY(tenant_id,delivery_id),
  UNIQUE(delivery_id),
  UNIQUE(tenant_id,envelope_id),
  FOREIGN KEY(sender_tenant_id,envelope_id) REFERENCES amdn_messaging.envelopes(tenant_id,envelope_id),
  FOREIGN KEY(tenant_id,recipient_user_id,recipient_postman_id)
    REFERENCES amdn_identity.postmen(tenant_id,owner_user_id,postman_id),
  FOREIGN KEY(tenant_id,recipient_user_id,recipient_device_id,recipient_key_id)
    REFERENCES amdn_identity.identity_key_records(tenant_id,user_id,device_id,key_id),
  CHECK(expires_at > accepted_at AND expires_at <= accepted_at + interval '24 hours')
);
CREATE INDEX inbox_recipient_stored
  ON amdn_messaging.inbox_deliveries(tenant_id,recipient_user_id,recipient_device_id,stored_at ASC,delivery_id ASC);

-- Append-only broker event deduplication ledger preventing duplicate delivery effects.
CREATE TABLE amdn_messaging.processed_events (
  tenant_id uuid NOT NULL,
  user_id uuid NOT NULL,
  event_id uuid NOT NULL,
  envelope_id uuid NOT NULL,
  delivery_id uuid,
  outcome text NOT NULL CHECK(outcome IN ('inbox_stored','failed_permanent','expired')),
  processed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY(tenant_id,event_id),
  UNIQUE(event_id),
  FOREIGN KEY(tenant_id,delivery_id) REFERENCES amdn_messaging.inbox_deliveries(tenant_id,delivery_id),
  CHECK((outcome='inbox_stored' AND delivery_id IS NOT NULL)
     OR (outcome IN ('failed_permanent','expired') AND delivery_id IS NULL))
);

-- Append-only device storage receipts (naturally idempotent per delivery and receipt_kind).
CREATE TABLE amdn_messaging.delivery_receipts (
  tenant_id uuid NOT NULL,
  receipt_id uuid NOT NULL DEFAULT gen_random_uuid(),
  delivery_id uuid NOT NULL,
  user_id uuid NOT NULL,
  device_id uuid NOT NULL,
  receipt_kind text COLLATE "C" NOT NULL DEFAULT 'device_stored' CHECK(receipt_kind='device_stored'),
  received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY(tenant_id,delivery_id,receipt_kind),
  UNIQUE(receipt_id),
  FOREIGN KEY(tenant_id,delivery_id) REFERENCES amdn_messaging.inbox_deliveries(tenant_id,delivery_id),
  FOREIGN KEY(tenant_id,user_id,device_id) REFERENCES amdn_identity.devices(tenant_id,user_id,device_id)
);

CREATE FUNCTION amdn_messaging.preserve_inbox_delivery() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
  IF TG_OP IN ('DELETE','TRUNCATE') THEN
    RAISE EXCEPTION 'Inbox deliveries are retained' USING ERRCODE='23514';
  ELSIF TG_OP='INSERT' THEN
    IF NEW.state<>'INBOX_STORED' THEN
      RAISE EXCEPTION 'Inbox deliveries start INBOX_STORED' USING ERRCODE='23514';
    END IF;
    NEW.ciphertext_sha256 := sha256(NEW.ciphertext);
    NEW.state_version := 1;
    NEW.updated_at := NEW.stored_at;
    RETURN NEW;
  END IF;
  IF ROW(NEW.tenant_id,NEW.delivery_id,NEW.recipient_user_id,NEW.recipient_postman_id,NEW.recipient_device_id,
      NEW.recipient_key_id,NEW.sender_tenant_id,NEW.sender_user_id,NEW.sender_postman_id,NEW.sender_device_id,
      NEW.sender_key_id,NEW.envelope_id,NEW.client_message_id,NEW.conversation_id,NEW.recipient_address,
      NEW.envelope_version,NEW.content_type,NEW.encryption_profile,NEW.ciphertext,NEW.ciphertext_sha256,
      NEW.client_created_at,NEW.accepted_at,NEW.expires_at,NEW.stored_at)
    IS DISTINCT FROM ROW(OLD.tenant_id,OLD.delivery_id,OLD.recipient_user_id,OLD.recipient_postman_id,OLD.recipient_device_id,
      OLD.recipient_key_id,OLD.sender_tenant_id,OLD.sender_user_id,OLD.sender_postman_id,OLD.sender_device_id,
      OLD.sender_key_id,OLD.envelope_id,OLD.client_message_id,OLD.conversation_id,OLD.recipient_address,
      OLD.envelope_version,OLD.content_type,OLD.encryption_profile,OLD.ciphertext,OLD.ciphertext_sha256,
      OLD.client_created_at,OLD.accepted_at,OLD.expires_at,OLD.stored_at) THEN
    RAISE EXCEPTION 'Inbox delivery payload and identity are immutable' USING ERRCODE='23514';
  END IF;
  IF OLD.state IN ('DEVICE_ACKED','EXPIRED') AND NEW IS DISTINCT FROM OLD THEN
    RAISE EXCEPTION 'Terminal inbox delivery state is immutable' USING ERRCODE='23514';
  END IF;
  IF NEW IS DISTINCT FROM OLD THEN
    IF OLD.state_version=9007199254740991 OR NEW.state_version<>OLD.state_version+1
      OR NEW.updated_at < OLD.updated_at
      OR NOT (OLD.state='INBOX_STORED' AND NEW.state IN ('DEVICE_ACKED','EXPIRED')) THEN
      RAISE EXCEPTION 'Invalid inbox delivery state transition' USING ERRCODE='23514';
    END IF;
  END IF;
  RETURN NEW;
END $body$;

CREATE TRIGGER preserve_inbox_delivery BEFORE INSERT OR UPDATE OR DELETE ON amdn_messaging.inbox_deliveries
  FOR EACH ROW EXECUTE FUNCTION amdn_messaging.preserve_inbox_delivery();
CREATE TRIGGER retain_inbox_delivery BEFORE TRUNCATE ON amdn_messaging.inbox_deliveries
  FOR EACH STATEMENT EXECUTE FUNCTION amdn_messaging.preserve_inbox_delivery();
CREATE TRIGGER preserve_processed_events BEFORE UPDATE OR DELETE ON amdn_messaging.processed_events
  FOR EACH ROW EXECUTE FUNCTION amdn_messaging.preserve_append_only();
CREATE TRIGGER retain_processed_events BEFORE TRUNCATE ON amdn_messaging.processed_events
  FOR EACH STATEMENT EXECUTE FUNCTION amdn_messaging.preserve_append_only();
CREATE TRIGGER preserve_delivery_receipts BEFORE UPDATE OR DELETE ON amdn_messaging.delivery_receipts
  FOR EACH ROW EXECUTE FUNCTION amdn_messaging.preserve_append_only();
CREATE TRIGGER retain_delivery_receipts BEFORE TRUNCATE ON amdn_messaging.delivery_receipts
  FOR EACH STATEMENT EXECUTE FUNCTION amdn_messaging.preserve_append_only();

-- Enable and force RLS on all three new delivery tables.
DO $rls$
DECLARE tab text;
BEGIN
  FOREACH tab IN ARRAY ARRAY['inbox_deliveries','processed_events','delivery_receipts'] LOOP
    EXECUTE format('ALTER TABLE amdn_messaging.%I ENABLE ROW LEVEL SECURITY', tab);
    EXECUTE format('ALTER TABLE amdn_messaging.%I FORCE ROW LEVEL SECURITY', tab);
    EXECUTE format('CREATE POLICY owner_access ON amdn_messaging.%I TO amdn_identity_owner USING(true) WITH CHECK(true)', tab);
  END LOOP;
END $rls$;

-- Transaction-local delivery worker RLS context predicate for recipient-scoped writes.
CREATE FUNCTION amdn_delivery.recipient_context(p_tenant uuid,p_user uuid) RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $body$
  SELECT p_tenant = nullif(current_setting('amdn.delivery_tenant_id',true),'')::uuid
     AND p_user = nullif(current_setting('amdn.delivery_user_id',true),'')::uuid;
$body$;

CREATE POLICY delivery_executor_scope ON amdn_messaging.inbox_deliveries TO amdn_delivery_executor
  USING(amdn_delivery.recipient_context(tenant_id,recipient_user_id))
  WITH CHECK(amdn_delivery.recipient_context(tenant_id,recipient_user_id));
CREATE POLICY delivery_executor_scope ON amdn_messaging.processed_events TO amdn_delivery_executor
  USING(amdn_delivery.recipient_context(tenant_id,user_id))
  WITH CHECK(amdn_delivery.recipient_context(tenant_id,user_id));

-- Narrow owner-defined internal helpers for cross-tenant verification and outbox/envelope transitions.
-- Never granted to amdn_delivery_worker or PUBLIC.
CREATE FUNCTION amdn_delivery.load_pending_outbox(p_limit integer) RETURNS jsonb
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
  WITH batch AS (
    SELECT event_id,tenant_id,sender_user_id,envelope_id,event_type,aggregate_version,
           recipient_tenant_id,recipient_user_id,recipient_device_id,recipient_key_id,
           attempts,created_at
    FROM amdn_messaging.outbox_events
    WHERE status='pending'
    ORDER BY created_at ASC,event_id ASC
    LIMIT LEAST(GREATEST(COALESCE(p_limit,1),1),100)
    FOR UPDATE SKIP LOCKED
  )
  SELECT COALESCE(jsonb_agg(jsonb_build_object(
    'event_id',event_id,
    'sender_tenant_id',tenant_id,
    'sender_user_id',sender_user_id,
    'envelope_id',envelope_id,
    'event_type',event_type,
    'aggregate_version',aggregate_version,
    'recipient_tenant_id',recipient_tenant_id,
    'recipient_user_id',recipient_user_id,
    'recipient_device_id',recipient_device_id,
    'recipient_key_id',recipient_key_id,
    'attempts',attempts,
    'created_at',created_at) ORDER BY created_at ASC,event_id ASC), '[]'::jsonb)
  FROM batch;
$body$;

CREATE FUNCTION amdn_delivery.publish_outbox_and_queue(p_event_id uuid) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
DECLARE
  v_outbox amdn_messaging.outbox_events;
  v_env amdn_messaging.envelopes;
  v_now timestamptz;
BEGIN
  SELECT * INTO v_outbox FROM amdn_messaging.outbox_events
    WHERE event_id=p_event_id FOR UPDATE;
  IF NOT FOUND THEN RETURN jsonb_build_object('outcome','not_found'); END IF;

  v_now := clock_timestamp();
  IF v_outbox.status='pending' THEN
    UPDATE amdn_messaging.outbox_events
      SET status='published',published_at=v_now,attempts=attempts+1
      WHERE event_id=p_event_id;
  END IF;

  -- Advance ACCEPTED -> QUEUED only; late publish confirmation never regresses INBOX_STORED or terminal states.
  SELECT * INTO v_env FROM amdn_messaging.envelopes
    WHERE tenant_id=v_outbox.tenant_id AND envelope_id=v_outbox.envelope_id FOR UPDATE;
  IF FOUND AND v_env.current_state='ACCEPTED' THEN
    v_now := GREATEST(v_now, v_env.updated_at);
    UPDATE amdn_messaging.envelopes
      SET current_state='QUEUED',state_version=v_env.state_version+1,failure_reason='none',updated_at=v_now
      WHERE tenant_id=v_env.tenant_id AND envelope_id=v_env.envelope_id;
    INSERT INTO amdn_messaging.delivery_events(tenant_id,envelope_id,state_version,from_state,to_state,reason,occurred_at)
      VALUES(v_env.tenant_id,v_env.envelope_id,v_env.state_version+1,'ACCEPTED','QUEUED','none',v_now);
    RETURN jsonb_build_object('outcome','ok','already_published',v_outbox.status='published','envelope_state','QUEUED');
  END IF;

  RETURN jsonb_build_object('outcome','ok','already_published',v_outbox.status='published',
    'envelope_state',COALESCE(v_env.current_state,'ACCEPTED'));
END $body$;

CREATE FUNCTION amdn_delivery.find_processed_event(p_event_id uuid)
RETURNS TABLE(tenant_id uuid,user_id uuid,envelope_id uuid,delivery_id uuid,outcome text)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
  SELECT p.tenant_id,p.user_id,p.envelope_id,p.delivery_id,p.outcome
  FROM amdn_messaging.processed_events p
  WHERE p.event_id=p_event_id;
$body$;

CREATE FUNCTION amdn_delivery.verify_outbox_envelope(p_event_id uuid,p_sender_tenant_id uuid,p_envelope_id uuid)
RETURNS TABLE(
  sender_tenant_id uuid,sender_user_id uuid,sender_postman_id uuid,sender_device_id uuid,sender_key_id uuid,
  envelope_id uuid,client_message_id uuid,conversation_id uuid,recipient_address text,
  recipient_tenant_id uuid,recipient_user_id uuid,recipient_postman_id uuid,recipient_device_id uuid,recipient_key_id uuid,
  envelope_version text,content_type text,encryption_profile text,ciphertext bytea,ciphertext_sha256 bytea,
  client_created_at timestamptz,accepted_at timestamptz,expires_at timestamptz,current_state text,state_version bigint
)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
  SELECT e.tenant_id,e.sender_user_id,e.sender_postman_id,e.sender_device_id,e.sender_key_id,
         e.envelope_id,e.client_message_id,e.conversation_id,e.recipient_address,
         e.recipient_tenant_id,e.recipient_user_id,e.recipient_postman_id,e.recipient_device_id,e.recipient_key_id,
         e.envelope_version,e.content_type,e.encryption_profile,e.ciphertext,e.ciphertext_sha256,
         e.client_created_at,e.accepted_at,e.expires_at,e.current_state,e.state_version
  FROM amdn_messaging.outbox_events o
  JOIN amdn_messaging.envelopes e ON e.tenant_id=o.tenant_id AND e.envelope_id=o.envelope_id
  WHERE o.event_id=p_event_id AND o.tenant_id=p_sender_tenant_id AND o.envelope_id=p_envelope_id
  FOR UPDATE OF e;
$body$;

CREATE FUNCTION amdn_delivery.check_recipient_delivery_authority(
  p_tenant uuid,p_user uuid,p_postman uuid,p_device uuid,p_key uuid,p_address text
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
DECLARE
  v_receive boolean;
  v_device_status text;
  v_key_status text;
BEGIN
  SELECT p.receive_enabled INTO v_receive
  FROM amdn_identity.tenants t
  JOIN amdn_identity.users u ON u.tenant_id=t.tenant_id AND u.user_id=p_user
  JOIN amdn_identity.memberships m ON m.tenant_id=t.tenant_id AND m.user_id=p_user
  JOIN amdn_identity.postmen p ON p.tenant_id=t.tenant_id AND p.owner_user_id=p_user AND p.postman_id=p_postman
  JOIN amdn_identity.communication_addresses a ON a.tenant_id=t.tenant_id AND a.user_id=p_user
    AND a.postman_id=p_postman AND a.normalized_address=p_address
  WHERE t.tenant_id=p_tenant AND t.status='active' AND u.status='active'
    AND m.status='active' AND p.status='active' AND a.status='active'
  FOR SHARE OF t,u,m,p,a;
  IF NOT FOUND OR NOT v_receive THEN RETURN 'policy_denied'; END IF;

  SELECT d.status,k.status INTO v_device_status,v_key_status
  FROM amdn_identity.devices d
  JOIN amdn_identity.identity_key_records k
    ON k.tenant_id=d.tenant_id AND k.user_id=d.user_id AND k.device_id=d.device_id AND k.key_id=p_key
  WHERE d.tenant_id=p_tenant AND d.user_id=p_user AND d.device_id=p_device
  FOR SHARE OF d,k;
  IF NOT FOUND OR v_device_status IS DISTINCT FROM 'credential_active' OR v_key_status IS DISTINCT FROM 'active' THEN
    RETURN 'identity_changed';
  END IF;

  RETURN 'ok';
END $body$;

CREATE FUNCTION amdn_delivery.advance_envelope_state(
  p_tenant uuid,p_envelope_id uuid,p_new_state text,p_reason text
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
DECLARE
  v_env amdn_messaging.envelopes;
  v_now timestamptz;
BEGIN
  SELECT * INTO v_env FROM amdn_messaging.envelopes
    WHERE tenant_id=p_tenant AND envelope_id=p_envelope_id FOR UPDATE;
  IF NOT FOUND THEN RETURN 'not_found'; END IF;
  IF v_env.current_state IN ('DEVICE_ACKED','EXPIRED','FAILED') THEN
    RETURN v_env.current_state;
  END IF;
  IF NOT ((v_env.current_state='ACCEPTED' AND p_new_state IN ('QUEUED','INBOX_STORED','EXPIRED','FAILED'))
       OR (v_env.current_state='QUEUED' AND p_new_state IN ('INBOX_STORED','EXPIRED','FAILED'))
       OR (v_env.current_state='INBOX_STORED' AND p_new_state IN ('DEVICE_ACKED','EXPIRED'))) THEN
    RETURN v_env.current_state;
  END IF;

  v_now := GREATEST(clock_timestamp(), v_env.updated_at);
  UPDATE amdn_messaging.envelopes
    SET current_state=p_new_state,state_version=v_env.state_version+1,failure_reason=p_reason,updated_at=v_now
    WHERE tenant_id=p_tenant AND envelope_id=p_envelope_id;
  INSERT INTO amdn_messaging.delivery_events(tenant_id,envelope_id,state_version,from_state,to_state,reason,occurred_at)
    VALUES(p_tenant,p_envelope_id,v_env.state_version+1,v_env.current_state,p_new_state,p_reason,v_now);
  RETURN p_new_state;
END $body$;

CREATE FUNCTION amdn_delivery.set_recipient_context(p_tenant uuid,p_user uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
  PERFORM set_config('amdn.delivery_tenant_id',COALESCE(p_tenant::text,''),true),
          set_config('amdn.delivery_user_id',COALESCE(p_user::text,''),true);
END $body$;

-- Minimal executor privileges: forced RLS on inbox_deliveries and processed_events only; no DELETE/TRUNCATE.
GRANT USAGE ON SCHEMA amdn_delivery,amdn_messaging TO amdn_delivery_executor;
GRANT USAGE ON SCHEMA amdn_delivery TO amdn_delivery_worker;
GRANT SELECT,INSERT ON amdn_messaging.inbox_deliveries,amdn_messaging.processed_events TO amdn_delivery_executor;
GRANT EXECUTE ON FUNCTION
  amdn_delivery.recipient_context(uuid,uuid),
  amdn_delivery.load_pending_outbox(integer),
  amdn_delivery.publish_outbox_and_queue(uuid),
  amdn_delivery.find_processed_event(uuid),
  amdn_delivery.verify_outbox_envelope(uuid,uuid,uuid),
  amdn_delivery.check_recipient_delivery_authority(uuid,uuid,uuid,uuid,uuid,text),
  amdn_delivery.advance_envelope_state(uuid,uuid,text,text),
  amdn_delivery.set_recipient_context(uuid,uuid)
  TO amdn_delivery_executor;

-- Execute-only worker entry functions owned by amdn_delivery_executor.
CREATE FUNCTION amdn_delivery.claim_pending_outbox(p_limit integer DEFAULT 20) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
  IF p_limit IS NULL OR p_limit < 1 OR p_limit > 100 THEN
    RETURN jsonb_build_object('outcome','invalid_request');
  END IF;
  RETURN jsonb_build_object('outcome','ok','events',amdn_delivery.load_pending_outbox(p_limit));
END $body$;

CREATE FUNCTION amdn_delivery.mark_outbox_published(p_event_id uuid) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
  IF p_event_id IS NULL OR p_event_id='00000000-0000-0000-0000-000000000000'::uuid THEN
    RETURN jsonb_build_object('outcome','invalid_request');
  END IF;
  RETURN amdn_delivery.publish_outbox_and_queue(p_event_id);
END $body$;

CREATE FUNCTION amdn_delivery.deliver_to_inbox(
  p_event_id uuid,p_sender_tenant_id uuid,p_envelope_id uuid,
  p_recipient_tenant_id uuid,p_recipient_user_id uuid,p_recipient_device_id uuid,p_recipient_key_id uuid
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
DECLARE
  v_env record;
  v_prev record;
  v_auth text;
  v_delivery_id uuid;
  v_now timestamptz;
BEGIN
  IF p_event_id IS NULL OR p_event_id='00000000-0000-0000-0000-000000000000'::uuid
    OR p_sender_tenant_id IS NULL OR p_sender_tenant_id='00000000-0000-0000-0000-000000000000'::uuid
    OR p_envelope_id IS NULL OR p_envelope_id='00000000-0000-0000-0000-000000000000'::uuid
    OR p_recipient_tenant_id IS NULL OR p_recipient_tenant_id='00000000-0000-0000-0000-000000000000'::uuid
    OR p_recipient_user_id IS NULL OR p_recipient_user_id='00000000-0000-0000-0000-000000000000'::uuid
    OR p_recipient_device_id IS NULL OR p_recipient_device_id='00000000-0000-0000-0000-000000000000'::uuid
    OR p_recipient_key_id IS NULL OR p_recipient_key_id='00000000-0000-0000-0000-000000000000'::uuid THEN
    RETURN jsonb_build_object('outcome','invalid_request');
  END IF;

  -- Verify authoritative outbox + envelope provenance and reject forged recipient routing claims.
  SELECT * INTO v_env FROM amdn_delivery.verify_outbox_envelope(p_event_id,p_sender_tenant_id,p_envelope_id);
  IF NOT FOUND THEN RETURN jsonb_build_object('outcome','not_found'); END IF;
  IF v_env.recipient_tenant_id<>p_recipient_tenant_id
    OR v_env.recipient_user_id<>p_recipient_user_id
    OR v_env.recipient_device_id<>p_recipient_device_id
    OR v_env.recipient_key_id<>p_recipient_key_id THEN
    RETURN jsonb_build_object('outcome','conflict');
  END IF;

  -- Idempotent deduplication on event_id.
  SELECT * INTO v_prev FROM amdn_delivery.find_processed_event(p_event_id);
  IF FOUND THEN
    IF v_prev.tenant_id<>p_recipient_tenant_id OR v_prev.envelope_id<>p_envelope_id THEN
      RETURN jsonb_build_object('outcome','conflict');
    END IF;
    RETURN jsonb_build_object('outcome',v_prev.outcome,'delivery_id',v_prev.delivery_id,'duplicate',true);
  END IF;

  IF v_env.current_state IN ('DEVICE_ACKED','EXPIRED','FAILED') THEN
    RETURN jsonb_build_object('outcome',
      CASE WHEN v_env.current_state='EXPIRED' THEN 'expired'
           WHEN v_env.current_state='FAILED' THEN 'failed_permanent'
           ELSE 'already_acked' END,
      'duplicate',true);
  END IF;

  PERFORM amdn_delivery.set_recipient_context(v_env.recipient_tenant_id,v_env.recipient_user_id);

  -- Evaluate expiry strictly after locking the envelope.
  v_now := clock_timestamp();
  IF v_now >= v_env.expires_at THEN
    PERFORM amdn_delivery.advance_envelope_state(v_env.sender_tenant_id,v_env.envelope_id,'EXPIRED','expired');
    INSERT INTO amdn_messaging.processed_events(tenant_id,user_id,event_id,envelope_id,delivery_id,outcome,processed_at)
      VALUES(v_env.recipient_tenant_id,v_env.recipient_user_id,p_event_id,v_env.envelope_id,NULL,'expired',v_now)
      ON CONFLICT DO NOTHING;
    RETURN jsonb_build_object('outcome','expired','duplicate',false);
  END IF;

  -- Verify current recipient membership, receive policy and active addressed device/key.
  v_auth := amdn_delivery.check_recipient_delivery_authority(
    v_env.recipient_tenant_id,v_env.recipient_user_id,v_env.recipient_postman_id,
    v_env.recipient_device_id,v_env.recipient_key_id,v_env.recipient_address);
  IF v_auth IS DISTINCT FROM 'ok' THEN
    PERFORM amdn_delivery.advance_envelope_state(v_env.sender_tenant_id,v_env.envelope_id,'FAILED',v_auth);
    INSERT INTO amdn_messaging.processed_events(tenant_id,user_id,event_id,envelope_id,delivery_id,outcome,processed_at)
      VALUES(v_env.recipient_tenant_id,v_env.recipient_user_id,p_event_id,v_env.envelope_id,NULL,'failed_permanent',v_now)
      ON CONFLICT DO NOTHING;
    RETURN jsonb_build_object('outcome','failed_permanent','reason',v_auth,'duplicate',false);
  END IF;

  -- Atomic commit of recipient inbox delivery, processed_events deduplication and sender INBOX_STORED status.
  INSERT INTO amdn_messaging.inbox_deliveries(
    tenant_id,recipient_user_id,recipient_postman_id,recipient_device_id,recipient_key_id,
    sender_tenant_id,sender_user_id,sender_postman_id,sender_device_id,sender_key_id,
    envelope_id,client_message_id,conversation_id,recipient_address,
    envelope_version,content_type,encryption_profile,ciphertext,ciphertext_sha256,
    client_created_at,accepted_at,expires_at,stored_at)
  VALUES(
    v_env.recipient_tenant_id,v_env.recipient_user_id,v_env.recipient_postman_id,
    v_env.recipient_device_id,v_env.recipient_key_id,
    v_env.sender_tenant_id,v_env.sender_user_id,v_env.sender_postman_id,
    v_env.sender_device_id,v_env.sender_key_id,
    v_env.envelope_id,v_env.client_message_id,v_env.conversation_id,v_env.recipient_address,
    v_env.envelope_version,v_env.content_type,v_env.encryption_profile,v_env.ciphertext,v_env.ciphertext_sha256,
    v_env.client_created_at,v_env.accepted_at,v_env.expires_at,v_now)
  ON CONFLICT (tenant_id,envelope_id) DO NOTHING
  RETURNING delivery_id INTO v_delivery_id;

  IF v_delivery_id IS NULL THEN
    SELECT delivery_id INTO v_delivery_id FROM amdn_messaging.inbox_deliveries
      WHERE tenant_id=v_env.recipient_tenant_id AND envelope_id=v_env.envelope_id;
  END IF;

  INSERT INTO amdn_messaging.processed_events(tenant_id,user_id,event_id,envelope_id,delivery_id,outcome,processed_at)
    VALUES(v_env.recipient_tenant_id,v_env.recipient_user_id,p_event_id,v_env.envelope_id,v_delivery_id,'inbox_stored',v_now)
    ON CONFLICT DO NOTHING;

  PERFORM amdn_delivery.advance_envelope_state(v_env.sender_tenant_id,v_env.envelope_id,'INBOX_STORED','none');

  RETURN jsonb_build_object('outcome','inbox_stored','delivery_id',v_delivery_id,'duplicate',false);
END $body$;

CREATE FUNCTION amdn_delivery.record_delivery_failure(
  p_event_id uuid,p_sender_tenant_id uuid,p_envelope_id uuid,p_reason text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
DECLARE
  v_env record;
  v_now timestamptz;
BEGIN
  IF p_event_id IS NULL OR p_event_id='00000000-0000-0000-0000-000000000000'::uuid
    OR p_sender_tenant_id IS NULL OR p_sender_tenant_id='00000000-0000-0000-0000-000000000000'::uuid
    OR p_envelope_id IS NULL OR p_envelope_id='00000000-0000-0000-0000-000000000000'::uuid
    OR p_reason IS NULL OR p_reason NOT IN ('retry_exhausted','routing_unavailable') THEN
    RETURN jsonb_build_object('outcome','invalid_request');
  END IF;

  SELECT * INTO v_env FROM amdn_delivery.verify_outbox_envelope(p_event_id,p_sender_tenant_id,p_envelope_id);
  IF NOT FOUND THEN RETURN jsonb_build_object('outcome','not_found'); END IF;

  -- Provider retries or failures must NEVER turn INBOX_STORED or terminal states into FAILED.
  IF v_env.current_state NOT IN ('ACCEPTED','QUEUED') THEN
    RETURN jsonb_build_object('outcome','not_eligible','current_state',v_env.current_state);
  END IF;

  v_now := clock_timestamp();
  PERFORM amdn_delivery.set_recipient_context(v_env.recipient_tenant_id,v_env.recipient_user_id);
  PERFORM amdn_delivery.advance_envelope_state(v_env.sender_tenant_id,v_env.envelope_id,'FAILED',p_reason);
  INSERT INTO amdn_messaging.processed_events(tenant_id,user_id,event_id,envelope_id,delivery_id,outcome,processed_at)
    VALUES(v_env.recipient_tenant_id,v_env.recipient_user_id,p_event_id,v_env.envelope_id,NULL,'failed_permanent',v_now)
    ON CONFLICT DO NOTHING;

  RETURN jsonb_build_object('outcome','failed_permanent','reason',p_reason);
END $body$;

REVOKE ALL ON amdn_messaging.inbox_deliveries,amdn_messaging.processed_events,amdn_messaging.delivery_receipts
  FROM PUBLIC,amdn_identity_runtime,amdn_identity_provisioner,amdn_identity_enrollment,
       amdn_identity_ceremony_executor,amdn_messaging_app,amdn_messaging_executor,amdn_delivery_worker;
REVOKE ALL ON FUNCTION amdn_messaging.preserve_inbox_delivery()
  FROM PUBLIC,amdn_identity_runtime,amdn_identity_provisioner,amdn_identity_enrollment,
       amdn_identity_ceremony_executor,amdn_messaging_app,amdn_messaging_executor,amdn_delivery_worker,amdn_delivery_executor;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA amdn_delivery
  FROM PUBLIC,amdn_identity_runtime,amdn_identity_provisioner,amdn_identity_enrollment,
       amdn_identity_ceremony_executor,amdn_messaging_app,amdn_messaging_executor,amdn_delivery_worker;
GRANT EXECUTE ON FUNCTION
  amdn_delivery.recipient_context(uuid,uuid),
  amdn_delivery.load_pending_outbox(integer),
  amdn_delivery.publish_outbox_and_queue(uuid),
  amdn_delivery.find_processed_event(uuid),
  amdn_delivery.verify_outbox_envelope(uuid,uuid,uuid),
  amdn_delivery.check_recipient_delivery_authority(uuid,uuid,uuid,uuid,uuid,text),
  amdn_delivery.advance_envelope_state(uuid,uuid,text,text),
  amdn_delivery.set_recipient_context(uuid,uuid)
  TO amdn_delivery_executor;

GRANT CREATE ON SCHEMA amdn_delivery TO amdn_delivery_executor;
ALTER FUNCTION amdn_delivery.claim_pending_outbox(integer) OWNER TO amdn_delivery_executor;
ALTER FUNCTION amdn_delivery.mark_outbox_published(uuid) OWNER TO amdn_delivery_executor;
ALTER FUNCTION amdn_delivery.deliver_to_inbox(uuid,uuid,uuid,uuid,uuid,uuid,uuid) OWNER TO amdn_delivery_executor;
ALTER FUNCTION amdn_delivery.record_delivery_failure(uuid,uuid,uuid,text) OWNER TO amdn_delivery_executor;
REVOKE CREATE ON SCHEMA amdn_delivery FROM amdn_delivery_executor;
SET LOCAL ROLE amdn_delivery_executor;
GRANT EXECUTE ON FUNCTION
  amdn_delivery.claim_pending_outbox(integer),
  amdn_delivery.mark_outbox_published(uuid),
  amdn_delivery.deliver_to_inbox(uuid,uuid,uuid,uuid,uuid,uuid,uuid),
  amdn_delivery.record_delivery_failure(uuid,uuid,uuid,text)
  TO amdn_delivery_worker,amdn_identity_owner;
SET LOCAL ROLE amdn_identity_owner;
