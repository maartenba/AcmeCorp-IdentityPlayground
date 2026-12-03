using System.Collections.Concurrent;
using Duende.IdentityServer.Configuration;
using Duende.IdentityServer.Services.KeyManagement;
using Microsoft.IdentityModel.Tokens;

namespace AcmeCorp.IdentityServer.PostQuantum;

/// <summary>
/// IdentityServer's key manager can only generate RSA and EC keys. Each ML-DSA algorithm therefore borrows an
/// algorithm name the key manager knows but that isn't configured (a "slot"). The key manager runs its normal
/// lifecycle for the slot; <see cref="PostQuantumKeyProtector"/> stores an ML-DSA key whenever it creates one,
/// and <see cref="PostQuantumKeyProjection"/> hands out the ML-DSA key wherever the slot appears.
/// The slot name is never persisted, published or used to sign, so it may differ between restarts.
/// </summary>
internal sealed class PostQuantumKeySlot : SigningAlgorithmOptions
{
    public required string Algorithm { get; init; }
}

internal sealed class PostQuantumKeySlots
{
    // Every algorithm the key manager can create a key for. EC first: those keys are the cheapest to generate.
    private static readonly string[] Candidates =
        ["ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "RS256", "RS384", "RS512"];

    private readonly KeyManagementOptions _options;
    private readonly ConcurrentDictionary<string, MLDsaKeyContainer> _keys = new();

    public PostQuantumKeySlots(KeyManagementOptions options)
    {
        _options = options;
        All = options.SigningAlgorithms.OfType<PostQuantumKeySlot>().ToArray();
    }

    public IReadOnlyList<PostQuantumKeySlot> All { get; }

    /// <summary>Adds one slot per ML-DSA algorithm, after the classical ones (so those stay the default).</summary>
    public static void Configure(KeyManagementOptions options, IReadOnlyCollection<string> algorithms)
    {
        if (!options.Enabled)
        {
            throw new InvalidOperationException("Post-quantum signing requires automatic key management.");
        }

        var configured = options.SigningAlgorithms.Where(a => a is not PostQuantumKeySlot).ToList();
        if (configured.Count == 0)
        {
            configured.Add(new SigningAlgorithmOptions("RS256")); // IdentityServer's own default
        }

        var free = new Queue<string>(Candidates.Except(configured.Select(a => a.Name)));
        if (free.Count < algorithms.Count)
        {
            throw new InvalidOperationException(
                $"Post-quantum signing needs {algorithms.Count} unused RS/PS/ES algorithm name(s) to manage ML-DSA keys.");
        }

        options.SigningAlgorithms = [.. configured, .. algorithms.Select(a => new PostQuantumKeySlot { Name = free.Dequeue(), Algorithm = a })];
    }

    public PostQuantumKeySlot? BySlotName(string? name) => All.FirstOrDefault(s => s.Name == name);

    public PostQuantumKeySlot? ByAlgorithm(string? algorithm) => All.FirstOrDefault(s => s.Algorithm == algorithm);

    public void Remember(MLDsaKeyContainer key)
    {
        _keys[key.Id] = key;

        // Drop keys the key manager has retired; it never hands those out again.
        var retired = key.Created - (_options.RotationInterval + _options.RetentionDuration);
        foreach (var old in _keys.Values.Where(k => k.Created < retired))
        {
            _keys.TryRemove(old.Id, out _);
        }
    }

    /// <summary>Maps a key from the key manager to the ML-DSA key it stands for (by kid, so caches may copy).</summary>
    public KeyContainer Resolve(KeyContainer key)
    {
        if (BySlotName(key.Algorithm) is null)
        {
            return key;
        }

        return _keys.TryGetValue(key.Id, out var mlDsaKey)
            ? mlDsaKey
            : throw new InvalidOperationException(
                $"Key manager returned unknown post-quantum key '{key.Id}'. See PostQuantumStartup for the compatibility check.");
    }
}

/// <summary>Placeholder for a stored key; only its id, algorithm and creation date are used by the key manager.</summary>
internal sealed class LifecycleHandle(string id, string algorithm, DateTime created) : KeyContainer(id, algorithm, created)
{
    public override AsymmetricSecurityKey ToSecurityKey() =>
        throw new InvalidOperationException("A post-quantum lifecycle handle cannot be used for signing.");
}

/// <summary>Decorates <see cref="IKeyManager"/> so its consumers see ML-DSA keys instead of slot keys.</summary>
internal sealed class PostQuantumKeyProjection(IKeyManager inner, PostQuantumKeySlots slots) : IKeyManager
{
    public async Task<IReadOnlyCollection<KeyContainer>> GetAllKeysAsync(CancellationToken ct) =>
        (await inner.GetAllKeysAsync(ct)).Select(slots.Resolve).ToArray();

    public async Task<IReadOnlyCollection<KeyContainer>> GetCurrentKeysAsync(CancellationToken ct) =>
        (await inner.GetCurrentKeysAsync(ct)).Select(slots.Resolve).ToArray();
}
