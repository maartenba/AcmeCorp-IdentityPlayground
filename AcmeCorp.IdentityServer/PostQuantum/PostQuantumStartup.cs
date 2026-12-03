using System.Text;
using Duende.IdentityServer.Configuration;
using Duende.IdentityServer.Internal;
using Duende.IdentityServer.Models;
using Duende.IdentityServer.Services;
using Duende.IdentityServer.Services.KeyManagement;
using Duende.IdentityServer.Stores;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Logging.Abstractions;

namespace AcmeCorp.IdentityServer.PostQuantum;

/// <summary>
/// Runs before the server accepts requests:
/// 1. checks that this IdentityServer version's key manager still behaves the way the slot adapter expects,
///    so an upgrade that changes it fails at startup with a clear message instead of when signing;
/// 2. imports keys from the earlier sample's separate key store, so upgrading doesn't replace a key that
///    outstanding tokens were signed with.
/// </summary>
internal sealed class PostQuantumStartup(
    PostQuantumOptions options,
    PostQuantumKeySlots slots,
    IServiceScopeFactory scopes,
    ILoggerFactory loggerFactory) : IHostedService
{
    private readonly ILogger _logger = loggerFactory.CreateLogger<PostQuantumStartup>();

    public async Task StartAsync(CancellationToken ct)
    {
        await CheckKeyManagerCompatibilityAsync(ct);
        await ImportLegacyKeysAsync(ct);
    }

    public Task StopAsync(CancellationToken ct) => Task.CompletedTask;

    private async Task CheckKeyManagerCompatibilityAsync(CancellationToken ct)
    {
        // A throw-away key manager on an in-memory store, configured like the real one.
        var probe = new IdentityServerOptions();
        probe.KeyManagement.InitializationDuration = TimeSpan.Zero;
        probe.KeyManagement.InitializationSynchronizationDelay = TimeSpan.Zero;
        probe.KeyManagement.SigningAlgorithms = [new SigningAlgorithmOptions("ES256")];
        PostQuantumKeySlots.Configure(probe.KeyManagement, slots.All.Select(s => s.Algorithm).ToArray());

        var probeSlots = new PostQuantumKeySlots(probe.KeyManagement);
        var dataProtection = new EphemeralDataProtectionProvider();
        var protector = new PostQuantumKeyProtector(
            new DataProtectionKeyProtector(probe.KeyManagement, dataProtection), probeSlots, probe.KeyManagement, dataProtection);
        var store = new MemoryKeyStore();

        IKeyManager NewKeyManager() => new PostQuantumKeyProjection(
            new KeyManager(probe, store, new MemoryKeyCache(), protector, TimeProvider.System,
                new DefaultConcurrencyLock<KeyManager>(), NullLogger<KeyManager>.Instance, new NoIssuerName()),
            probeSlots);

        try
        {
            var manager = NewKeyManager();
            var created = await manager.GetCurrentKeysAsync(ct);    // creates keys
            var cached = await manager.GetCurrentKeysAsync(ct);     // served from the key manager's cache
            var reloaded = await NewKeyManager().GetCurrentKeysAsync(ct); // loaded back from the store

            foreach (var algorithm in probeSlots.All.Select(s => s.Algorithm))
            {
                var ids = new[] { created, cached, reloaded }
                    .Select(keys => keys.OfType<MLDsaKeyContainer>().Single(k => k.Algorithm == algorithm))
                    .Select(k => k.Id).Distinct().ToArray();
                var stored = store.Keys.Where(k => k.Algorithm == algorithm).Select(k => k.Id).ToArray();

                if (ids.Length != 1 || stored.Length != 1 || stored[0] != ids[0])
                {
                    throw new InvalidOperationException($"{algorithm}: key manager did not keep one ML-DSA key across create, cache and reload.");
                }

                var key = reloaded.OfType<MLDsaKeyContainer>().Single(k => k.Algorithm == algorithm).ToSecurityKey();
                var data = Encoding.UTF8.GetBytes("probe");
                var signature = key.CryptoProviderFactory.CreateForSigning(key, algorithm).Sign(data);
                if (!key.CryptoProviderFactory.CreateForVerifying(key, algorithm).Verify(data, signature))
                {
                    throw new InvalidOperationException($"{algorithm}: signature did not verify.");
                }
            }
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                "Post-quantum signing is not compatible with this version of Duende IdentityServer's automatic key " +
                $"management ({typeof(KeyManager).Assembly.GetName().Version}). Disable PostQuantum:Enabled or update the adapter.", ex);
        }

        _logger.LogDebug("Post-quantum key management compatibility check passed");
    }

    private async Task ImportLegacyKeysAsync(CancellationToken ct)
    {
        var path = Path.GetFullPath(options.LegacyKeyPath);
        if (!Directory.Exists(path))
        {
            return;
        }

        var legacy = await new FileSystemKeyStore(path, loggerFactory.CreateLogger<FileSystemKeyStore>()).LoadKeysAsync(ct);

        await using var scope = scopes.CreateAsyncScope();
        var store = scope.ServiceProvider.GetRequiredService<ISigningKeyStore>();
        var existing = (await store.LoadKeysAsync(ct)).Select(k => k.Id).ToHashSet();

        // Copied as-is: the record format, data protection purpose and kid are unchanged since the earlier version.
        foreach (var key in legacy.Where(k => PostQuantumAlgorithms.IsPostQuantum(k.Algorithm) && !existing.Contains(k.Id)))
        {
            await store.StoreKeyAsync(key, ct);
            _logger.LogInformation("Imported {alg} signing key {kid} from {path}", key.Algorithm, key.Id, path);
        }

        var archive = $"{path}.imported-{DateTime.UtcNow:yyyyMMddHHmmss}";
        Directory.Move(path, archive);
        _logger.LogInformation("Moved legacy post-quantum key directory to {archive}", archive);
    }

    private sealed class MemoryKeyStore : ISigningKeyStore
    {
        public List<SerializedKey> Keys { get; } = [];
        public Task<IReadOnlyCollection<SerializedKey>> LoadKeysAsync(CancellationToken ct) => Task.FromResult<IReadOnlyCollection<SerializedKey>>(Keys.ToArray());
        public Task StoreKeyAsync(SerializedKey key, CancellationToken ct) { Keys.Add(key); return Task.CompletedTask; }
        public Task DeleteKeyAsync(string id, CancellationToken ct) { Keys.RemoveAll(k => k.Id == id); return Task.CompletedTask; }
    }

    private sealed class MemoryKeyCache : ISigningKeyStoreCache
    {
        private IReadOnlyCollection<KeyContainer>? _keys;
        public Task<IReadOnlyCollection<KeyContainer>?> GetKeysAsync(CancellationToken ct) => Task.FromResult(_keys);
        public Task StoreKeysAsync(IReadOnlyCollection<KeyContainer> keys, TimeSpan duration, CancellationToken ct) { _keys = keys; return Task.CompletedTask; }
    }

    private sealed class NoIssuerName : IIssuerNameService
    {
        public Task<string> GetCurrentAsync(CancellationToken ct) => Task.FromResult("urn:post-quantum-probe");
    }
}
