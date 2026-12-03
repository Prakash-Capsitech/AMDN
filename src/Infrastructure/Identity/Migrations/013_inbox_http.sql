-- F3.4 committed-visibility inbox pagination and opt-in Gateway inbox/ack HTTP foundation.
-- Applied migrations 001-012 remain byte-for-byte unchanged.

-- Committed-visibility sequence assigned strictly after acquiring a per-device transaction
-- advisory lock during inbox insertion so concurrent commits for a device can never be skipped.
CREATE SEQUENCE amdn_messaging.inbox_visibility_seq AS bigint START WITH 1 INCREMENT BY 1 NO CYCLE;
REVOKE ALL ON SEQUENCE amdn_messaging.inbox_visibility_seq
  FROM PUBLIC,amdn_identity_runtime,amdn_identity_provisioner,amdn_identity_enrollment,
       amdn_identity_ceremony_executor,amdn_messaging_app,amdn_messaging_executor,
       amdn_delivery_worker,amdn_delivery_executor;

ALTER TABLE amdn_messaging.inbox_deliveries
  ADD COLUMN visibility_seq bigint NOT NULL DEFAULT nextval('amdn_messaging.inbox_visibility_seq')
  CHECK(visibility_seq BETWEEN 1 AND 9007199254740991);
ALTER TABLE amdn_messaging.inbox_deliveries
  ALTER COLUMN visibility_seq DROP DEFAULT;

CREATE UNIQUE INDEX inbox_device_visibility
  ON amdn_messaging.inbox_deliveries(tenant_id,recipient_user_id,recipient_device_id,visibility_seq ASC,delivery_id ASC);

CREATE FUNCTION amdn_messaging.assign_and_preserve_inbox_visibility() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
  IF TG_OP='INSERT' THEN
    PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text || ':' || NEW.recipient_device_id::text, 18641013));
    NEW.visibility_seq := nextval('amdn_messaging.inbox_visibility_seq');
    RETURN NEW;
  END IF;
  IF NEW.visibility_seq IS DISTINCT FROM OLD.visibility_seq THEN
    RAISE EXCEPTION 'Inbox delivery visibility sequence is immutable' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END $body$;

REVOKE ALL ON FUNCTION amdn_messaging.assign_and_preserve_inbox_visibility()
  FROM PUBLIC,amdn_identity_runtime,amdn_identity_provisioner,amdn_identity_enrollment,
       amdn_identity_ceremony_executor,amdn_messaging_app,amdn_messaging_executor,
       amdn_delivery_worker,amdn_delivery_executor;

-- Prefixed with a_ so visibility_seq is assigned before preserve_inbox_delivery runs.
CREATE TRIGGER a_inbox_visibility BEFORE INSERT OR UPDATE ON amdn_messaging.inbox_deliveries
  FOR EACH ROW EXECUTE FUNCTION amdn_messaging.assign_and_preserve_inbox_visibility();

-- Execute-only recipient inbox page reader owned by amdn_messaging_executor.
-- Returns retained INBOX_STORED (strictly unexpired) and DEVICE_ACKED items for the caller's
-- current credential_active device in committed visibility_seq order under forced RLS.
CREATE FUNCTION amdn_messaging.read_inbox(
  p_tenant uuid,p_issuer text,p_subject text,p_limit integer,
  p_expected_user_id uuid DEFAULT NULL,p_expected_device_id uuid DEFAULT NULL,
  p_after_seq bigint DEFAULT NULL,p_after_delivery_id uuid DEFAULT NULL,
  p_cursor_expires_at timestamptz DEFAULT NULL
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
DECLARE
  v_ctx record;
  v_device_id uuid;
  v_key_id uuid;
  v_now timestamptz;
  v_has_cursor boolean;
  v_after_seq bigint := 0;
  v_after_id uuid := '00000000-0000-0000-0000-000000000000'::uuid;
  v_rows jsonb := '[]'::jsonb;
  v_has_more boolean := false;
  v_last_seq bigint;
  v_last_delivery_id uuid;
BEGIN
  IF p_tenant IS NULL OR p_tenant='00000000-0000-0000-0000-000000000000'::uuid
    OR p_issuer IS NULL OR p_subject IS NULL
    OR p_limit IS NULL OR p_limit < 1 OR p_limit > 100 THEN
    RETURN jsonb_build_object('outcome','invalid_request');
  END IF;

  IF p_expected_user_id IS NULL AND p_expected_device_id IS NULL
    AND p_after_seq IS NULL AND p_after_delivery_id IS NULL AND p_cursor_expires_at IS NULL THEN
    v_has_cursor := false;
  ELSIF p_expected_user_id IS NOT NULL AND p_expected_user_id<>'00000000-0000-0000-0000-000000000000'::uuid
    AND p_expected_device_id IS NOT NULL AND p_expected_device_id<>'00000000-0000-0000-0000-000000000000'::uuid
    AND p_after_seq IS NOT NULL AND p_after_seq BETWEEN 1 AND 9007199254740991
    AND p_after_delivery_id IS NOT NULL AND p_after_delivery_id<>'00000000-0000-0000-0000-000000000000'::uuid
    AND p_cursor_expires_at IS NOT NULL AND isfinite(p_cursor_expires_at) THEN
    v_has_cursor := true;
    v_after_seq := p_after_seq;
    v_after_id := p_after_delivery_id;
  ELSE
    RETURN jsonb_build_object('outcome','invalid_request');
  END IF;

  SELECT * INTO v_ctx FROM amdn_messaging.messaging_context(p_tenant,p_issuer,p_subject);
  IF NOT FOUND THEN RETURN jsonb_build_object('outcome','not_found'); END IF;

  PERFORM FROM amdn_messaging.messaging_grants
    WHERE tenant_id=p_tenant AND user_id=v_ctx.user_id AND postman_id=v_ctx.postman_id
      AND action='inbox.read' AND status='active' AND expires_at>clock_timestamp()
    FOR SHARE;
  IF NOT FOUND THEN RETURN jsonb_build_object('outcome','forbidden'); END IF;

  -- Require caller's current credential_active device and active bound messaging key, locked FOR SHARE.
  SELECT k.device_id,k.key_id INTO v_device_id,v_key_id
  FROM amdn_messaging.lock_sender_key(p_tenant,v_ctx.user_id) k;
  IF NOT FOUND THEN RETURN jsonb_build_object('outcome','forbidden'); END IF;

  v_now := clock_timestamp();
  IF v_has_cursor THEN
    -- Verify binding to exact user and active device BEFORE checking retention expiry.
    IF p_expected_user_id IS DISTINCT FROM v_ctx.user_id OR p_expected_device_id IS DISTINCT FROM v_device_id THEN
      RETURN jsonb_build_object('outcome','invalid_request');
    END IF;
    IF v_now >= p_cursor_expires_at THEN
      RETURN jsonb_build_object('outcome','cursor_expired');
    END IF;
  END IF;

  -- Read p_limit + 1 rows using B-tree row-value Index Cond on inbox_device_visibility.
  WITH fetched AS (
    SELECT delivery_id,recipient_device_id,recipient_key_id,state,state_version,
           sender_tenant_id,sender_user_id,sender_postman_id,sender_device_id,sender_key_id,
           envelope_id,client_message_id,conversation_id,recipient_address,
           envelope_version,content_type,encryption_profile,ciphertext,
           client_created_at,accepted_at,expires_at,visibility_seq
    FROM amdn_messaging.inbox_deliveries
    WHERE tenant_id=p_tenant
      AND recipient_user_id=v_ctx.user_id
      AND recipient_postman_id=v_ctx.postman_id
      AND recipient_device_id=v_device_id
      AND (state='DEVICE_ACKED' OR (state='INBOX_STORED' AND expires_at > v_now))
      AND (visibility_seq,delivery_id) > (v_after_seq,v_after_id)
    ORDER BY visibility_seq ASC,delivery_id ASC
    LIMIT (p_limit + 1)
  ),
  page AS (
    SELECT *
    FROM fetched
    ORDER BY visibility_seq ASC,delivery_id ASC
    LIMIT p_limit
  )
  SELECT
    (SELECT count(*) > p_limit FROM fetched),
    (SELECT visibility_seq FROM page ORDER BY visibility_seq DESC,delivery_id DESC LIMIT 1),
    (SELECT delivery_id FROM page ORDER BY visibility_seq DESC,delivery_id DESC LIMIT 1),
    COALESCE((
      SELECT jsonb_agg(jsonb_build_object(
        'delivery_id',delivery_id,
        'recipient_device_id',recipient_device_id,
        'recipient_key_id',recipient_key_id,
        'state',state,
        'state_version',state_version,
        'envelope_id',envelope_id,
        'sender_tenant_id',sender_tenant_id,
        'sender_user_id',sender_user_id,
        'sender_postman_id',sender_postman_id,
        'sender_device_id',sender_device_id,
        'sender_key_id',sender_key_id,
        'client_message_id',client_message_id,
        'conversation_id',conversation_id,
        'recipient_address',recipient_address,
        'envelope_version',envelope_version,
        'content_type',content_type,
        'encryption_profile',encryption_profile,
        'ciphertext_hex',encode(ciphertext,'hex'),
        'client_created_at',client_created_at,
        'accepted_at',accepted_at,
        'expires_at',expires_at,
        'visibility_seq',visibility_seq) ORDER BY visibility_seq ASC,delivery_id ASC)
      FROM page
    ), '[]'::jsonb)
  INTO v_has_more,v_last_seq,v_last_delivery_id,v_rows;

  RETURN jsonb_build_object(
    'outcome','ok',
    'user_id',v_ctx.user_id,
    'device_id',v_device_id,
    'server_time',v_now,
    'has_more',v_has_more,
    'last_visibility_seq',v_last_seq,
    'last_delivery_id',v_last_delivery_id,
    'items',v_rows);
END $body$;

REVOKE ALL ON FUNCTION amdn_messaging.read_inbox(uuid,text,text,integer,uuid,uuid,bigint,uuid,timestamptz)
  FROM PUBLIC,amdn_identity_runtime,amdn_identity_provisioner,amdn_identity_enrollment,
       amdn_identity_ceremony_executor,amdn_messaging_app,amdn_delivery_worker,amdn_delivery_executor;
GRANT CREATE ON SCHEMA amdn_messaging TO amdn_messaging_executor;
ALTER FUNCTION amdn_messaging.read_inbox(uuid,text,text,integer,uuid,uuid,bigint,uuid,timestamptz) OWNER TO amdn_messaging_executor;
REVOKE CREATE ON SCHEMA amdn_messaging FROM amdn_messaging_executor;
SET LOCAL ROLE amdn_messaging_executor;
GRANT EXECUTE ON FUNCTION amdn_messaging.read_inbox(uuid,text,text,integer,uuid,uuid,bigint,uuid,timestamptz)
  TO amdn_messaging_app,amdn_identity_owner;
SET LOCAL ROLE amdn_identity_owner;
