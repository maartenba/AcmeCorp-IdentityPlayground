using System.Security.Claims;
using Duende.IdentityServer.Models;
using Duende.IdentityServer.Services;

namespace AcmeCorp.IdentityServer.PostQuantum;

/// <summary>
/// IdentityServer derives the hash algorithm for the <c>at_hash</c>/<c>c_hash</c> claims from the digits at the
/// end of the signing algorithm name (RS256 → SHA-256). For "ML-DSA-65" that yields "-65" and throws, which
/// would make every ID token from the token endpoint fail. OpenID Connect does not define a hash for ML-DSA, and
/// Microsoft.IdentityModel's OIDC validator cannot map one either. Both claims are optional in the code flow, so
/// they are omitted for ML-DSA signed ID tokens (implicit/hybrid flows, where they are required, are not supported
/// for ML-DSA clients).
/// </summary>
public class PostQuantumTokenService(ITokenService inner, IKeyMaterialService keys) : ITokenService
{
    public async Task<Token> CreateIdentityTokenAsync(TokenCreationRequest request, CancellationToken ct)
    {
        var credentials = await keys.GetSigningCredentialsAsync(
            request.ValidatedRequest.Client.AllowedIdentityTokenSigningAlgorithms, ct);

        if (!PostQuantumAlgorithms.IsPostQuantum(credentials?.Algorithm))
        {
            return await inner.CreateIdentityTokenAsync(request, ct);
        }

        var accessTokenToHash = request.AccessTokenToHash;
        var codeToHash = request.AuthorizationCodeToHash;
        request.AccessTokenToHash = null;
        request.AuthorizationCodeToHash = null;
        try
        {
            return await inner.CreateIdentityTokenAsync(request, ct);
        }
        finally
        {
            request.AccessTokenToHash = accessTokenToHash;
            request.AuthorizationCodeToHash = codeToHash;
        }
    }

    public Task<Token> CreateAccessTokenAsync(TokenCreationRequest request, CancellationToken ct) =>
        inner.CreateAccessTokenAsync(request, ct);

    public Task<string> CreateSecurityTokenAsync(Token token, CancellationToken ct) =>
        inner.CreateSecurityTokenAsync(token, ct);
}
