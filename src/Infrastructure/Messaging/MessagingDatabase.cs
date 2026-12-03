using Npgsql;

namespace AMDN.Infrastructure.Messaging;

public static class MessagingDatabase
{
    public static NpgsqlDataSource Pool(string connectionString, int maximumPoolSize = 4)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maximumPoolSize, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(maximumPoolSize, 20);
        var settings = new NpgsqlConnectionStringBuilder(connectionString)
        {
            Pooling = true,
            MinPoolSize = 0,
            MaxPoolSize = maximumPoolSize,
            NoResetOnClose = false,
            Multiplexing = false,
            Enlist = false,
            Timeout = 5,
            CommandTimeout = 5,
            IncludeErrorDetail = false,
            LogParameters = false
        };
        if (!string.IsNullOrEmpty(settings.Options))
            throw new ArgumentException("Messaging startup options are not supported.", nameof(connectionString));
        var builder = new NpgsqlDataSourceBuilder(settings.ConnectionString);
        builder.UsePhysicalConnectionInitializer(
            _ => throw new NotSupportedException("Open messaging connections asynchronously."),
            async connection =>
            {
                await using var check = new NpgsqlCommand("""
                    SELECT NOT (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication)
                      AND pg_has_role(current_user,'amdn_messaging_app','USAGE')
                      AND NOT EXISTS(SELECT FROM pg_roles WHERE rolname IN ('amdn_messaging_app','amdn_messaging_executor')
                        AND (rolcanlogin OR rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication))
                      AND NOT EXISTS(SELECT FROM unnest(ARRAY['amdn_identity_owner','amdn_identity_runtime','amdn_identity_provisioner','amdn_identity_enrollment','amdn_identity_ceremony_executor','amdn_delivery_worker','amdn_delivery_executor']) r
                        WHERE pg_has_role('amdn_messaging_executor',r,'MEMBER'))
                      AND NOT EXISTS(SELECT FROM unnest(ARRAY['amdn_identity_owner','amdn_identity_runtime','amdn_identity_provisioner','amdn_identity_enrollment','amdn_identity_ceremony_executor','amdn_messaging_executor','amdn_delivery_worker','amdn_delivery_executor']) r
                        WHERE pg_has_role(current_user,r,'MEMBER'))
                      AND NOT EXISTS(SELECT FROM pg_roles r
                        WHERE (r.rolsuper OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication)
                          AND pg_has_role(current_user,r.oid,'MEMBER'))
                      AND NOT EXISTS(SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                        WHERE n.nspname IN ('amdn_identity','amdn_enrollment','amdn_messaging','amdn_delivery') AND c.relkind IN ('r','p','v','m','f')
                          AND (pg_has_role(current_user,c.relowner,'MEMBER')
                            OR has_table_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
                            OR has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')))
                      AND NOT has_schema_privilege(current_user,'amdn_identity','CREATE')
                      AND NOT has_schema_privilege(current_user,'amdn_enrollment','CREATE')
                      AND NOT has_schema_privilege(current_user,'amdn_messaging','CREATE')
                      AND NOT has_schema_privilege(current_user,'amdn_delivery','CREATE')
                      AND NOT has_schema_privilege(current_user,'amdn_identity','USAGE')
                      AND NOT has_schema_privilege(current_user,'amdn_enrollment','USAGE')
                      AND NOT has_schema_privilege(current_user,'amdn_delivery','USAGE')
                      AND has_schema_privilege(current_user,'amdn_messaging','USAGE')
                      AND NOT EXISTS(SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                        WHERE n.nspname IN ('amdn_identity','amdn_enrollment','amdn_delivery') AND has_function_privilege(current_user,p.oid,'EXECUTE'))
                      AND (SELECT count(*) FILTER (WHERE has_function_privilege(current_user,p.oid,'EXECUTE'))=6
                        AND bool_and(
                          CASE WHEN p.proname=ANY(ARRAY['authorize_action','submit_message','read_message_status','resolve_directory','acknowledge_delivery','read_inbox'])
                            THEN p.prosecdef AND p.proowner='amdn_messaging_executor'::regrole AND has_function_privilege(current_user,p.oid,'EXECUTE')
                            ELSE NOT has_function_privilege(current_user,p.oid,'EXECUTE')
                          END)
                        FROM pg_proc p WHERE p.pronamespace='amdn_messaging'::regnamespace)
                    FROM pg_roles WHERE rolname=current_user
                    """, connection);
                if (await check.ExecuteScalarAsync() is not true)
                    throw new InvalidOperationException("Messaging credential violates the execute-only role boundary.");
            });
        return builder.Build();
    }
}
