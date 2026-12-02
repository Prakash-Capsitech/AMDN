-- F2.4 transport preflight: establish current membership and action-grant
-- authority before a process-local tenant budget is charged or a 256 KiB
-- request body is buffered. Execution functions still reauthorize atomically.
CREATE FUNCTION amdn_messaging.authorize_action(
  p_tenant uuid,p_issuer text,p_subject text,p_action text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
DECLARE
  v_ctx record;
BEGIN
  IF p_tenant IS NULL OR p_tenant='00000000-0000-0000-0000-000000000000'::uuid
    OR p_issuer IS NULL OR p_subject IS NULL
    OR p_action IS NULL OR p_action NOT IN ('message.send','message.status','directory.resolve') THEN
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

REVOKE ALL ON FUNCTION amdn_messaging.authorize_action(uuid,text,text,text)
  FROM PUBLIC,amdn_identity_runtime,amdn_identity_provisioner,amdn_identity_enrollment,amdn_identity_ceremony_executor,amdn_messaging_app;
GRANT CREATE ON SCHEMA amdn_messaging TO amdn_messaging_executor;
ALTER FUNCTION amdn_messaging.authorize_action(uuid,text,text,text) OWNER TO amdn_messaging_executor;
REVOKE CREATE ON SCHEMA amdn_messaging FROM amdn_messaging_executor;
SET LOCAL ROLE amdn_messaging_executor;
GRANT EXECUTE ON FUNCTION amdn_messaging.authorize_action(uuid,text,text,text)
  TO amdn_messaging_app,amdn_identity_owner;
SET LOCAL ROLE amdn_identity_owner;
