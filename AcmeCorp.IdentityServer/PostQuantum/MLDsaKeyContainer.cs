using System.Security.Cryptography;
using System.Text.Json.Serialization;
using Duende.IdentityServer.Services.KeyManagement;
using Microsoft.IdentityModel.Tokens;

namespace AcmeCorp.IdentityServer.PostQuantum;

/// <summary>Persists the 32-byte seed; signing and public-key export share one initialized key.</summary>
internal sealed class MLDsaKeyContainer : KeyContainer
{
    private readonly MlDsaSecurityKey _key;
    public byte[] Seed { get; }

    [JsonConstructor]
    public MLDsaKeyContainer(string algorithm, DateTime created, byte[] seed)
        : this(algorithm, created, MLDsa.ImportMLDsaPrivateSeed(ToMLDsaAlgorithm(algorithm), seed), seed) { }

    private MLDsaKeyContainer(string algorithm, DateTime created, MLDsa mlDsa, byte[]? seed)
    {
        _key = new MlDsaSecurityKey(mlDsa);
        Id = _key.KeyId = Base64UrlEncoder.Encode(_key.ComputeJwkThumbprint());
        Algorithm = algorithm;
        Created = created;
        Seed = seed ?? mlDsa.ExportMLDsaPrivateSeed();
    }

    public static MLDsaKeyContainer Generate(string algorithm, DateTime created) =>
        new(algorithm, created, MLDsa.GenerateKey(ToMLDsaAlgorithm(algorithm)), null);

    public override AsymmetricSecurityKey ToSecurityKey() => _key;

    internal static MLDsaAlgorithm ToMLDsaAlgorithm(string name) => name switch
    {
        PostQuantumAlgorithms.MLDsa44 => MLDsaAlgorithm.MLDsa44,
        PostQuantumAlgorithms.MLDsa65 => MLDsaAlgorithm.MLDsa65,
        PostQuantumAlgorithms.MLDsa87 => MLDsaAlgorithm.MLDsa87,
        _ => throw new InvalidOperationException(
            $"Unsupported post-quantum algorithm '{name}'. Use ML-DSA-44, ML-DSA-65 or ML-DSA-87.")
    };
}
