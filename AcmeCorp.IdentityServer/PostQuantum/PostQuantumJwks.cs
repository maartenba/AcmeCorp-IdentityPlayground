using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using Duende.IdentityServer.Configuration;
using Duende.IdentityServer.Endpoints.Results;
using Duende.IdentityServer.Extensions;
using Duende.IdentityServer.Hosting;
using Duende.IdentityServer.ResponseHandling;
using Duende.IdentityServer.Services;
using Duende.IdentityServer.Stores;
using Duende.IdentityServer.Validation;
using Microsoft.IdentityModel.Tokens;
using JsonWebKey = Duende.IdentityServer.Models.JsonWebKey;

namespace AcmeCorp.IdentityServer.PostQuantum;

/// <summary>
/// JWK for ML-DSA keys: key type "AKP" (Algorithm Key Pair) with a <c>pub</c> member, RFC 9964.
/// IdentityServer's own <see cref="JsonWebKey"/> model has no <c>pub</c> member, hence this subclass.
/// </summary>
public class AkpJsonWebKey : JsonWebKey
{
    [JsonPropertyName("pub")]
    public string? pub { get; set; }
}

/// <summary>
/// IdentityServer's discovery generator only knows X509/RSA/EC keys and silently skips everything else,
/// so the ML-DSA key must be added to the JWKS explicitly.
/// </summary>
public class PostQuantumDiscoveryResponseGenerator(
    IdentityServerOptions options,
    IResourceStore resourceStore,
    IKeyMaterialService keys,
    ExtensionGrantValidator extensionGrants,
    ISecretsListParser secretParsers,
    IResourceOwnerPasswordValidator resourceOwnerValidator,
    ILogger<DiscoveryResponseGenerator> logger)
    : DiscoveryResponseGenerator(options, resourceStore, keys, extensionGrants, secretParsers,
        resourceOwnerValidator, logger)
{
    public override async Task<IReadOnlyCollection<JsonWebKey>> CreateJwkDocumentAsync(CancellationToken ct)
    {
        var webKeys = (await base.CreateJwkDocumentAsync(ct)).ToList();

        // The base implementation silently skips key types it does not know, so add ML-DSA keys ourselves.
        foreach (var info in await Keys.GetValidationKeysAsync(ct))
        {
            if (info.Key is not MlDsaSecurityKey mlDsaKey)
            {
                continue;
            }

            webKeys.Add(new AkpJsonWebKey
            {
                kty = JsonWebAlgorithmsKeyTypes.Akp, // "AKP"
                use = "sig",
                kid = mlDsaKey.KeyId,
                alg = info.SigningAlgorithm,
                pub = Base64UrlEncoder.Encode(mlDsaKey.MLDsa.ExportMLDsaPublicKey())
            });
        }

        return webKeys;
    }
}

/// <summary>
/// Writes the JWKS using each key's runtime type, so <see cref="AkpJsonWebKey.pub"/> is emitted.
/// (The default writer serializes by declared type and would drop it.)
/// </summary>
public class PostQuantumJsonWebKeysHttpWriter : IHttpResponseWriter<JsonWebKeysResult>
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    public Task WriteHttpResponse(JsonWebKeysResult result, HttpContext context)
    {
        if (result.MaxAge is >= 0)
        {
            context.Response.SetCache(result.MaxAge.Value, "Origin");
        }

        var json = JsonSerializer.Serialize(
            new { keys = result.WebKeys.Cast<object>().ToList() }, SerializerOptions);

        return context.Response.WriteJsonAsync(json, "application/json; charset=UTF-8");
    }
}
