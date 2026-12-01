using System.Security.Claims;
using AMDN.Identity.Devices;
using AMDN.Identity.Membership;
using Npgsql;

namespace AMDN.Infrastructure.Identity;

// Not registered with Gateway. Membership-scoped owner metadata read only;
// never authorizes message submission, key binding or public directory resolution.
public sealed class MessagingKeyStore(NpgsqlDataSource runtimeDatabase) : IMessagingKeyStore
{
    public async Task<MessagingKeyRecord?> ReadKeyAsync(ClaimsPrincipal caller, Guid selectedTenant, Guid keyId, CancellationToken cancellationToken = default)
    {
        if (keyId == Guid.Empty) return null;
        return await ExecuteAsync(caller, selectedTenant, async (connection, transaction, user) =>
        {
            await using var query = new NpgsqlCommand("""
                SELECT tenant_id,user_id,device_id,key_id,profile,public_key_bytes,key_fingerprint,status,record_version,created_at,updated_at,revoked_at
                FROM amdn_identity.identity_key_records
                WHERE tenant_id=@tenant AND user_id=@user AND key_id=@key
                """, connection, transaction);
            query.Parameters.AddWithValue("tenant", selectedTenant);
            query.Parameters.AddWithValue("user", user);
            query.Parameters.AddWithValue("key", keyId);
            await using var rows = await query.ExecuteReaderAsync(cancellationToken);
            return await rows.ReadAsync(cancellationToken) ? ReadKeyRow(rows) : null;
        }, cancellationToken);
    }

    public async Task<MessagingKeyRecord?> ReadActiveKeyAsync(ClaimsPrincipal caller, Guid selectedTenant, CancellationToken cancellationToken = default) =>
        await ExecuteAsync(caller, selectedTenant, async (connection, transaction, user) =>
        {
            // Defense in depth: require both the messaging key and its owning device to be active.
            await using var query = new NpgsqlCommand("""
                SELECT k.tenant_id,k.user_id,k.device_id,k.key_id,k.profile,k.public_key_bytes,k.key_fingerprint,
                       k.status,k.record_version,k.created_at,k.updated_at,k.revoked_at
                FROM amdn_identity.identity_key_records k
                JOIN amdn_identity.devices d ON d.tenant_id=k.tenant_id AND d.user_id=k.user_id AND d.device_id=k.device_id
                WHERE k.tenant_id=@tenant AND k.user_id=@user AND k.status='active' AND d.status='credential_active'
                """, connection, transaction);
            query.Parameters.AddWithValue("tenant", selectedTenant);
            query.Parameters.AddWithValue("user", user);
            await using var rows = await query.ExecuteReaderAsync(cancellationToken);
            return await rows.ReadAsync(cancellationToken) ? ReadKeyRow(rows) : null;
        }, cancellationToken);

    public async Task<CommunicationAddressRecord?> ReadAddressAsync(ClaimsPrincipal caller, Guid selectedTenant, string normalizedAddress, CancellationToken cancellationToken = default)
    {
        if (!MessagingKeyFingerprint.IsValidNormalizedAddress(normalizedAddress)) return null;
        return await ExecuteAsync(caller, selectedTenant, async (connection, transaction, user) =>
        {
            await using var query = new NpgsqlCommand("""
                SELECT address_id,tenant_id,user_id,postman_id,normalized_address,status,record_version,created_at,updated_at,revoked_at
                FROM amdn_identity.communication_addresses
                WHERE tenant_id=@tenant AND user_id=@user AND normalized_address=@address
                """, connection, transaction);
            query.Parameters.AddWithValue("tenant", selectedTenant);
            query.Parameters.AddWithValue("user", user);
            query.Parameters.AddWithValue("address", normalizedAddress);
            await using var rows = await query.ExecuteReaderAsync(cancellationToken);
            if (!await rows.ReadAsync(cancellationToken)) return null;
            return new CommunicationAddressRecord(rows.GetGuid(0), rows.GetGuid(1), rows.GetGuid(2), rows.GetGuid(3),
                rows.GetString(4), rows.GetString(5), rows.GetInt64(6), rows.GetDateTime(7), rows.GetDateTime(8),
                rows.IsDBNull(9) ? null : rows.GetDateTime(9));
        }, cancellationToken);
    }

    private async Task<T?> ExecuteAsync<T>(ClaimsPrincipal caller, Guid selectedTenant,
        Func<NpgsqlConnection, NpgsqlTransaction, Guid, Task<T?>> read, CancellationToken cancellationToken) where T : class
    {
        var subject = VerifiedExternalSubject.FromPrincipal(caller);
        if (subject is null || selectedTenant == Guid.Empty) return null;
        await using var connection = await runtimeDatabase.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        Guid user;
        await using (var resolve = new NpgsqlCommand("SELECT * FROM amdn_identity.resolve_membership(@issuer,@subject,@tenant)", connection, transaction))
        {
            resolve.Parameters.AddWithValue("issuer", subject.Issuer);
            resolve.Parameters.AddWithValue("subject", subject.Subject);
            resolve.Parameters.AddWithValue("tenant", selectedTenant);
            await using var rows = await resolve.ExecuteReaderAsync(cancellationToken);
            if (!await rows.ReadAsync(cancellationToken)) return null;
            if (rows.GetGuid(0) != selectedTenant) return null;
            user = rows.GetGuid(1);
            if (await rows.ReadAsync(cancellationToken)) return null;
        }
        await using (var context = new NpgsqlCommand("""
            SELECT set_config('amdn.tenant_id',@tenant,true),set_config('amdn.user_id',@user,true),
                   set_config('amdn.issuer',@issuer,true),set_config('amdn.subject',@subject,true)
            """, connection, transaction))
        {
            context.Parameters.AddWithValue("tenant", selectedTenant.ToString("D"));
            context.Parameters.AddWithValue("user", user.ToString("D"));
            context.Parameters.AddWithValue("issuer", subject.Issuer);
            context.Parameters.AddWithValue("subject", subject.Subject);
            await context.ExecuteNonQueryAsync(cancellationToken);
        }
        var result = await read(connection, transaction, user);
        await transaction.CommitAsync(cancellationToken);
        return result;
    }

    private static MessagingKeyRecord ReadKeyRow(NpgsqlDataReader rows) => new(
        rows.GetGuid(0), rows.GetGuid(1), rows.GetGuid(2), rows.GetGuid(3),
        rows.GetString(4), rows.GetFieldValue<byte[]>(5), rows.GetFieldValue<byte[]>(6),
        rows.GetString(7), rows.GetInt64(8), rows.GetDateTime(9), rows.GetDateTime(10),
        rows.IsDBNull(11) ? null : rows.GetDateTime(11));
}
