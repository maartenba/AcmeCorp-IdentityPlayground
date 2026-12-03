using System.Security.Cryptography;
using System.Text.Json;
using Duende.IdentityServer.Configuration;
using Duende.IdentityServer.Models;
using Duende.IdentityServer.Services.KeyManagement;
using Microsoft.AspNetCore.DataProtection;

namespace AcmeCorp.IdentityServer.PostQuantum;

/// <summary>
/// Decorates IdentityServer's key protector. Stores an ML-DSA key (32-byte seed, under its real algorithm and
/// RFC 7638 thumbprint kid) when the key manager creates a slot key, and reads it back as a slot key.
/// Classical keys are passed through untouched.
/// </summary>
internal sealed class PostQuantumKeyProtector(
    ISigningKeyProtector inner,
    PostQuantumKeySlots slots,
    KeyManagementOptions options,
    IDataProtectionProvider provider) : ISigningKeyProtector
{
    // Same purpose as the earlier sample versions, so their protected keys can be imported unchanged.
    public const string Purpose = "AcmeCorp.PostQuantumKeys";

    private readonly IDataProtector _protector = provider.CreateProtector(Purpose);

    public SerializedKey Protect(KeyContainer key)
    {
        if (slots.BySlotName(key.Algorithm) is not { } slot)
        {
            return inner.Protect(key);
        }

        // Independent key material: nothing from the key manager's throw-away key is kept.
        var mlDsaKey = MLDsaKeyContainer.Generate(slot.Algorithm, key.Created);
        key.Id = mlDsaKey.Id;
        slots.Remember(mlDsaKey);

        var json = JsonSerializer.Serialize(mlDsaKey);
        return new SerializedKey
        {
            Version = 1,
            Id = mlDsaKey.Id,
            Created = mlDsaKey.Created,
            Algorithm = mlDsaKey.Algorithm,
            DataProtected = options.DataProtectKeys,
            Data = options.DataProtectKeys ? _protector.Protect(json) : json
        };
    }

    public KeyContainer Unprotect(SerializedKey record)
    {
        if (slots.BySlotName(record.Algorithm) is not null)
        {
            // A real key stored under a name that is now a slot. The key manager ignores unknown algorithms.
            return new LifecycleHandle(record.Id, "unconfigured:" + record.Algorithm, record.Created);
        }

        if (!PostQuantumAlgorithms.IsPostQuantum(record.Algorithm))
        {
            return inner.Unprotect(record);
        }

        if (slots.ByAlgorithm(record.Algorithm) is not { } slot)
        {
            // ML-DSA variant that is no longer configured: ignored, kept until the key manager retires it.
            return new LifecycleHandle(record.Id, record.Algorithm, record.Created);
        }

        var json = record.DataProtected ? _protector.Unprotect(record.Data) : record.Data;
        var key = JsonSerializer.Deserialize<MLDsaKeyContainer>(json);
        if (key is null || key.Id != record.Id || key.Algorithm != record.Algorithm)
        {
            throw new CryptographicException($"Invalid ML-DSA signing key record '{record.Id}'.");
        }

        slots.Remember(key);
        return new LifecycleHandle(key.Id, slot.Name, key.Created);
    }
}

/// <summary>
/// Registered when post-quantum signing is off or unsupported, so ML-DSA keys left in a shared store are
/// quietly ignored (and retired on schedule) instead of logging errors on every key load.
/// </summary>
internal sealed class InertPostQuantumKeyProtector(ISigningKeyProtector inner) : ISigningKeyProtector
{
    public SerializedKey Protect(KeyContainer key) => inner.Protect(key);

    public KeyContainer Unprotect(SerializedKey record) =>
        PostQuantumAlgorithms.IsPostQuantum(record.Algorithm)
            ? new LifecycleHandle(record.Id, record.Algorithm, record.Created)
            : inner.Unprotect(record);
}
