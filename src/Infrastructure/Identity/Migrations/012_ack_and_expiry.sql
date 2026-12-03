-- F3.3 device acknowledgment, post-lock expiry races and expiry sweep worker boundary.
-- Applied migrations 001-011 remain byte-for-byte unchanged.
-- No Gateway inbox/ack HTTP route is enabled here (deferred to F3.4).

-- Expand messaging grants to cover recipient inbox reads and device acknowledgments.
ALTER TABLE amdn_messaging.messaging_grants
  DROP CONSTRAINT messaging_grants_action_check,
  ADD CONSTRAINT messaging_grants_action_check
    CHECK(action IN ('message.send','message.status','directory.resolve','inbox.read','delivery.ack'));

-- Partial indexes supporting bounded expiry sweeps without scanning terminal rows.
CREATE INDEX inbox_deliveries_expiring
  ON amdn_messaging.inbox_deliveries(expires_at ASC,delivery_id ASC)
  WHERE state='INBOX_STORED';
CREATE INDEX envelopes_expiring
  ON amdn_messaging.envelopes(expires_at ASC,envelope_id ASC)
  WHERE current_state IN ('ACCEPTED','QUEUED');

-- Forced-RLS recipient policies and minimal column grants for amdn_messaging_executor.
CREATE POLICY executor_scope ON amdn_messaging.inbox_deliveries TO amdn_messaging_executor
  USING(amdn_identity.active_context(tenant_id,recipient_user_id))
  WITH CHECK(amdn_identity.active_context(tenant_id,recipient_user_id));
CREATE POLICY executor_scope ON amdn_messaging.delivery_receipts TO amdn_messaging_executor
  USING(amdn_identity.active_context(tenant_id,user_id))
  WITH CHECK(amdn_identity.active_context(tenant_id,user_id));

GRANT SELECT ON amdn_messaging.inbox_deliveries,amdn_messaging.delivery_receipts TO amdn_messaging_executor;
GRANT UPDATE(state,state_version,updated_at) ON amdn_messaging.inbox_deliveries TO amdn_messaging_executor;
GRANT INSERT ON amdn_messaging.delivery_receipts TO amdn_messaging_executor;

-- Narrow owner-defined helper to verify and FOR SHARE lock the caller's active addressed device and key.
CREATE FUNCTION amdn_messaging.lock_recipient_device_key(
  p_tenant uuid,p_user uuid,p_device uuid,p_key uuid
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
  PERFORM 1
  FROM amdn_identity.devices d
  JOIN amdn_identity.identity_key_records k
    ON k.tenant_id=d.tenant_id AND k.user_id=d.user_id
   AND k.device_id=d.device_id AND k.key_id=p_key
  WHERE d.tenant_id=p_tenant AND d.user_id=p_user AND d.device_id=p_device
    AND amdn_identity.active_context(d.tenant_id,d.user_id)
    AND d.status='credential_active' AND k.status='active'
  FOR SHARE OF d,k;
  RETURN FOUND;
END $body$;

-- Narrow owner-defined helper to synchronize sender envelope state after recipient inbox ack/expiry.
-- Locks envelopes strictly AFTER inbox_deliveries (matching expiry sweep Pass 1) to stay deadlock-free.
CREATE FUNCTION amdn_messaging.complete_inbox_envelope_state(
  p_sender_tenant_id uuid,p_envelope_id uuid,p_new_state text,p_reason text
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
DECLARE
  v_env amdn_messaging.envelopes;
  v_now timestamptz;
BEGIN
  IF ((p_new_state='DEVICE_ACKED' AND p_reason='none')
   OR (p_new_state='EXPIRED' AND p_reason='expired')) IS NOT TRUE THEN
    RAISE EXCEPTION 'Invalid inbox completion transition' USING ERRCODE='23514';
  END IF;

  SELECT * INTO v_env FROM amdn_messaging.envelopes
    WHERE tenant_id=p_sender_tenant_id AND envelope_id=p_envelope_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Authoritative envelope missing for inbox delivery' USING ERRCODE='23514';
  END IF;
  IF amdn_identity.active_context(v_env.recipient_tenant_id,v_env.recipient_user_id) IS NOT TRUE THEN
    RAISE EXCEPTION 'Recipient context mismatch for envelope completion' USING ERRCODE='42501';
  END IF;

  IF v_env.current_state=p_new_state THEN
    RETURN v_env.current_state;
  END IF;
  IF v_env.current_state<>'INBOX_STORED' THEN
    RAISE EXCEPTION 'Envelope state % cannot complete to %', v_env.current_state, p_new_state USING ERRCODE='23514';
  END IF;

  v_now := GREATEST(clock_timestamp(), v_env.updated_at);
  UPDATE amdn_messaging.envelopes
    SET current_state=p_new_state,state_version=v_env.state_version+1,failure_reason=p_reason,updated_at=v_now
    WHERE tenant_id=p_sender_tenant_id AND envelope_id=p_envelope_id;
  INSERT INTO amdn_messaging.delivery_events(tenant_id,envelope_id,state_version,from_state,to_state,reason,occurred_at)
    VALUES(p_sender_tenant_id,p_envelope_id,v_env.state_version+1,'INBOX_STORED',p_new_state,p_reason,v_now);
  RETURN p_new_state;
END $body$;

REVOKE ALL ON FUNCTION
  amdn_messaging.lock_recipient_device_key(uuid,uuid,uuid,uuid),
  amdn_messaging.complete_inbox_envelope_state(uuid,uuid,text,text)
  FROM PUBLIC,amdn_identity_runtime,amdn_identity_provisioner,amdn_identity_enrollment,
       amdn_identity_ceremony_executor,amdn_messaging_app,amdn_delivery_worker,amdn_delivery_executor;
GRANT EXECUTE ON FUNCTION
  amdn_messaging.lock_recipient_device_key(uuid,uuid,uuid,uuid),
  amdn_messaging.complete_inbox_envelope_state(uuid,uuid,text,text)
  TO amdn_messaging_executor;

-- Update authorize_action (keeping amdn_messaging_executor ownership and grants) to accept inbox.read and delivery.ack.
GRANT CREATE ON SCHEMA amdn_messaging TO amdn_messaging_executor;
SET LOCAL ROLE amdn_messaging_executor;
CREATE OR REPLACE FUNCTION amdn_messaging.authorize_action(
  p_tenant uuid,p_issuer text,p_subject text,p_action text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
DECLARE
  v_ctx record;
BEGIN
  IF p_tenant IS NULL OR p_tenant='00000000-0000-0000-0000-000000000000'::uuid
    OR p_issuer IS NULL OR p_subject IS NULL
    OR p_action IS NULL
    OR p_action NOT IN ('message.send','message.status','directory.resolve','inbox.read','delivery.ack') THEN
    RETURN jsonb_build_object('outcome','invalid_request');
  END IF;

  SELECT * INTO v_ctx FROM amdn_messaging.messaging_context(p_tenant,p_issuer,p_subject);
  IF NOT FOUND THEN RETURN jsonb_build_object('outcome','not_found'); END IF;

  PERFORM FROM amdn_messaging.messaging_grants
    WHERE tenant_id=p_tenant AND user_id=v_ctx.user_id AND postman_id=v_ctx.postman_id
      AND action=p_action AND status='active' AND expires_at>clock_timestamp()
    FOR SHARE;
  IF NOT FOUND THEN RETURN jsonb_build_object('outcome','forbidden'); END IF;

  RETURN jsonb_build_object('outcome','ok');
END $body$;
SET LOCAL ROLE amdn_identity_owner;
REVOKE CREATE ON SCHEMA amdn_messaging FROM amdn_messaging_executor;

-- Execute-only recipient device acknowledgment entry function owned by amdn_messaging_executor.
-- Locks the inbox delivery, verifies active membership/grant/addressed device/key, and evaluates
-- expiry strictly AFTER locks. DEVICE_ACKED means durable sealed storage on the device, never decryption.
CREATE FUNCTION amdn_messaging.acknowledge_delivery(
  p_tenant uuid,p_issuer text,p_subject text,
  p_delivery_id uuid,p_device_id uuid,p_receipt_kind text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
DECLARE
  v_ctx record;
  v_del amdn_messaging.inbox_deliveries;
  v_rcpt amdn_messaging.delivery_receipts;
  v_now timestamptz;
  v_ts timestamptz;
BEGIN
  IF p_tenant IS NULL OR p_tenant='00000000-0000-0000-0000-000000000000'::uuid
    OR p_issuer IS NULL OR p_subject IS NULL
    OR p_delivery_id IS NULL OR p_delivery_id='00000000-0000-0000-0000-000000000000'::uuid
    OR p_device_id IS NULL OR p_device_id='00000000-0000-0000-0000-000000000000'::uuid
    OR p_receipt_kind IS DISTINCT FROM 'device_stored' THEN
    RETURN jsonb_build_object('outcome','invalid_request');
  END IF;

  SELECT * INTO v_ctx FROM amdn_messaging.messaging_context(p_tenant,p_issuer,p_subject);
  IF NOT FOUND THEN RETURN jsonb_build_object('outcome','not_found'); END IF;

  PERFORM FROM amdn_messaging.messaging_grants
    WHERE tenant_id=p_tenant AND user_id=v_ctx.user_id AND postman_id=v_ctx.postman_id
      AND action='delivery.ack' AND status='active' AND expires_at>clock_timestamp()
    FOR SHARE;
  IF NOT FOUND THEN RETURN jsonb_build_object('outcome','forbidden'); END IF;

  -- Lock recipient inbox delivery under forced RLS before verifying device/key and decision time.
  SELECT * INTO v_del FROM amdn_messaging.inbox_deliveries
    WHERE tenant_id=p_tenant AND delivery_id=p_delivery_id
    FOR UPDATE;
  IF NOT FOUND OR v_del.recipient_postman_id<>v_ctx.postman_id THEN
    RETURN jsonb_build_object('outcome','not_found');
  END IF;

  -- Stale, different, or revoked devices and revoked keys get no authority and cannot mutate status.
  IF p_device_id<>v_del.recipient_device_id
    OR amdn_messaging.lock_recipient_device_key(p_tenant,v_ctx.user_id,v_del.recipient_device_id,v_del.recipient_key_id) IS NOT TRUE THEN
    RETURN jsonb_build_object('outcome','forbidden');
  END IF;

  -- Obtain authoritative server decision time strictly AFTER all row locks.
  v_now := clock_timestamp();

  -- Duplicate authorized ack of DEVICE_ACKED returns the original receipt even after expiry.
  IF v_del.state='DEVICE_ACKED' THEN
    SELECT * INTO v_rcpt FROM amdn_messaging.delivery_receipts
      WHERE tenant_id=p_tenant AND delivery_id=p_delivery_id AND receipt_kind=p_receipt_kind;
    IF NOT FOUND OR v_rcpt.device_id<>p_device_id THEN
      RAISE EXCEPTION 'Missing or mismatched delivery receipt for DEVICE_ACKED delivery' USING ERRCODE='23514';
    END IF;
    RETURN jsonb_build_object(
      'outcome','ok',
      'duplicate',true,
      'receipt_id',v_rcpt.receipt_id,
      'delivery_id',v_rcpt.delivery_id,
      'device_id',v_rcpt.device_id,
      'receipt_kind',v_rcpt.receipt_kind,
      'received_at',v_rcpt.received_at);
  END IF;

  IF v_del.state='EXPIRED' THEN
    RETURN jsonb_build_object('outcome','conflict','reason','expired');
  END IF;

  -- Conditional transition: INBOX_STORED -> EXPIRED at or after expiry; INBOX_STORED -> DEVICE_ACKED strictly before.
  IF v_now >= v_del.expires_at THEN
    v_ts := GREATEST(v_now, v_del.updated_at);
    UPDATE amdn_messaging.inbox_deliveries
      SET state='EXPIRED',state_version=v_del.state_version+1,updated_at=v_ts
      WHERE tenant_id=p_tenant AND delivery_id=p_delivery_id;
    PERFORM amdn_messaging.complete_inbox_envelope_state(v_del.sender_tenant_id,v_del.envelope_id,'EXPIRED','expired');
    RETURN jsonb_build_object('outcome','conflict','reason','expired');
  END IF;

  v_ts := GREATEST(v_now, v_del.updated_at);
  INSERT INTO amdn_messaging.delivery_receipts(tenant_id,delivery_id,user_id,device_id,receipt_kind,received_at)
    VALUES(p_tenant,p_delivery_id,v_ctx.user_id,p_device_id,p_receipt_kind,v_ts)
    RETURNING * INTO v_rcpt;

  UPDATE amdn_messaging.inbox_deliveries
    SET state='DEVICE_ACKED',state_version=v_del.state_version+1,updated_at=v_ts
    WHERE tenant_id=p_tenant AND delivery_id=p_delivery_id;

  PERFORM amdn_messaging.complete_inbox_envelope_state(v_del.sender_tenant_id,v_del.envelope_id,'DEVICE_ACKED','none');

  RETURN jsonb_build_object(
    'outcome','ok',
    'duplicate',false,
    'receipt_id',v_rcpt.receipt_id,
    'delivery_id',v_rcpt.delivery_id,
    'device_id',v_rcpt.device_id,
    'receipt_kind',v_rcpt.receipt_kind,
    'received_at',v_rcpt.received_at);
END $body$;

REVOKE ALL ON FUNCTION amdn_messaging.acknowledge_delivery(uuid,text,text,uuid,uuid,text)
  FROM PUBLIC,amdn_identity_runtime,amdn_identity_provisioner,amdn_identity_enrollment,
       amdn_identity_ceremony_executor,amdn_messaging_app,amdn_delivery_worker,amdn_delivery_executor;
GRANT CREATE ON SCHEMA amdn_messaging TO amdn_messaging_executor;
ALTER FUNCTION amdn_messaging.acknowledge_delivery(uuid,text,text,uuid,uuid,text) OWNER TO amdn_messaging_executor;
REVOKE CREATE ON SCHEMA amdn_messaging FROM amdn_messaging_executor;
SET LOCAL ROLE amdn_messaging_executor;
GRANT EXECUTE ON FUNCTION amdn_messaging.acknowledge_delivery(uuid,text,text,uuid,uuid,text)
  TO amdn_messaging_app,amdn_identity_owner;
SET LOCAL ROLE amdn_identity_owner;

-- Narrow owner-defined expiry sweep helper.
-- Pass 1 locks due INBOX_STORED inbox_deliveries FIRST (FOR UPDATE SKIP LOCKED), then envelopes SECOND,
-- matching acknowledge_delivery's lock order to remain deadlock-free.
-- Pass 2 locks due pre-inbox (ACCEPTED/QUEUED) envelopes only (FOR UPDATE SKIP LOCKED).
CREATE FUNCTION amdn_delivery.sweep_due_expiries(p_limit integer) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
DECLARE
  v_limit integer := LEAST(GREATEST(COALESCE(p_limit,1),1),100);
  v_inbox record;
  v_env amdn_messaging.envelopes;
  v_cutoff timestamptz;
  v_now timestamptz;
  v_ts timestamptz;
  v_env_ts timestamptz;
  v_inbox_expired integer := 0;
  v_envelope_expired integer := 0;
BEGIN
  v_cutoff := clock_timestamp();
  FOR v_inbox IN
    SELECT tenant_id,delivery_id,sender_tenant_id,envelope_id,expires_at,state_version,updated_at
    FROM amdn_messaging.inbox_deliveries
    WHERE state='INBOX_STORED' AND expires_at <= v_cutoff
    ORDER BY expires_at ASC,delivery_id ASC
    LIMIT v_limit
    FOR UPDATE SKIP LOCKED
  LOOP
    v_now := clock_timestamp();
    IF v_now < v_inbox.expires_at THEN CONTINUE; END IF;
    v_ts := GREATEST(v_now, v_inbox.updated_at);
    UPDATE amdn_messaging.inbox_deliveries
      SET state='EXPIRED',state_version=v_inbox.state_version+1,updated_at=v_ts
      WHERE tenant_id=v_inbox.tenant_id AND delivery_id=v_inbox.delivery_id;

    SELECT * INTO v_env FROM amdn_messaging.envelopes
      WHERE tenant_id=v_inbox.sender_tenant_id AND envelope_id=v_inbox.envelope_id
      FOR UPDATE;
    IF FOUND AND v_env.current_state='INBOX_STORED' THEN
      v_env_ts := GREATEST(clock_timestamp(), v_env.updated_at);
      UPDATE amdn_messaging.envelopes
        SET current_state='EXPIRED',state_version=v_env.state_version+1,failure_reason='expired',updated_at=v_env_ts
        WHERE tenant_id=v_env.tenant_id AND envelope_id=v_env.envelope_id;
      INSERT INTO amdn_messaging.delivery_events(tenant_id,envelope_id,state_version,from_state,to_state,reason,occurred_at)
        VALUES(v_env.tenant_id,v_env.envelope_id,v_env.state_version+1,'INBOX_STORED','EXPIRED','expired',v_env_ts);
    END IF;
    v_inbox_expired := v_inbox_expired + 1;
  END LOOP;

  IF v_inbox_expired < v_limit THEN
    v_cutoff := clock_timestamp();
    FOR v_env IN
      SELECT *
      FROM amdn_messaging.envelopes
      WHERE current_state IN ('ACCEPTED','QUEUED') AND expires_at <= v_cutoff
      ORDER BY expires_at ASC,envelope_id ASC
      LIMIT (v_limit - v_inbox_expired)
      FOR UPDATE SKIP LOCKED
    LOOP
      v_now := clock_timestamp();
      IF v_now < v_env.expires_at THEN CONTINUE; END IF;
      v_env_ts := GREATEST(v_now, v_env.updated_at);
      UPDATE amdn_messaging.envelopes
        SET current_state='EXPIRED',state_version=v_env.state_version+1,failure_reason='expired',updated_at=v_env_ts
        WHERE tenant_id=v_env.tenant_id AND envelope_id=v_env.envelope_id;
      INSERT INTO amdn_messaging.delivery_events(tenant_id,envelope_id,state_version,from_state,to_state,reason,occurred_at)
        VALUES(v_env.tenant_id,v_env.envelope_id,v_env.state_version+1,v_env.current_state,'EXPIRED','expired',v_env_ts);
      v_envelope_expired := v_envelope_expired + 1;
    END LOOP;
  END IF;

  RETURN jsonb_build_object(
    'outcome','ok',
    'inbox_expired',v_inbox_expired,
    'envelope_expired',v_envelope_expired,
    'total_expired',v_inbox_expired + v_envelope_expired);
END $body$;

REVOKE ALL ON FUNCTION amdn_delivery.sweep_due_expiries(integer)
  FROM PUBLIC,amdn_identity_runtime,amdn_identity_provisioner,amdn_identity_enrollment,
       amdn_identity_ceremony_executor,amdn_messaging_app,amdn_messaging_executor,amdn_delivery_worker;
GRANT EXECUTE ON FUNCTION amdn_delivery.sweep_due_expiries(integer) TO amdn_delivery_executor;

-- Execute-only expiry sweep entry function owned by amdn_delivery_executor.
CREATE FUNCTION amdn_delivery.expire_due_deliveries(p_limit integer DEFAULT 50) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
  IF p_limit IS NULL OR p_limit < 1 OR p_limit > 100 THEN
    RETURN jsonb_build_object('outcome','invalid_request');
  END IF;
  RETURN amdn_delivery.sweep_due_expiries(p_limit);
END $body$;

REVOKE ALL ON FUNCTION amdn_delivery.expire_due_deliveries(integer)
  FROM PUBLIC,amdn_identity_runtime,amdn_identity_provisioner,amdn_identity_enrollment,
       amdn_identity_ceremony_executor,amdn_messaging_app,amdn_messaging_executor,amdn_delivery_worker;
GRANT CREATE ON SCHEMA amdn_delivery TO amdn_delivery_executor;
ALTER FUNCTION amdn_delivery.expire_due_deliveries(integer) OWNER TO amdn_delivery_executor;
REVOKE CREATE ON SCHEMA amdn_delivery FROM amdn_delivery_executor;
SET LOCAL ROLE amdn_delivery_executor;
GRANT EXECUTE ON FUNCTION amdn_delivery.expire_due_deliveries(integer)
  TO amdn_delivery_worker,amdn_identity_owner;
SET LOCAL ROLE amdn_identity_owner;
