---
title: "Post-Quantum Cryptography for OpenID Connect: ML-DSA Token Signing in Duende IdentityServer"
meta_description: "What the NSA's December 2026 post-quantum advisory means for OpenID Connect and OAuth, and a proof of concept that signs tokens with ML-DSA in Duende IdentityServer."
date_published: 2026-12-03
date_modified: 2026-12-03
slug: post-quantum-cryptography-identityserver-ml-dsa
primary_keyword: post-quantum cryptography
secondary_keywords: [NSA post-quantum advisory, CNSA 2.0, harvest now decrypt later, trust now forge later, X25519MLKEM768, crypto agility, PQC readiness, PQC migration, what is post-quantum cryptography, ML-DSA, ML-DSA signature size, post-quantum OpenID Connect, post-quantum JWT, ML-DSA .NET]
---

# Post-Quantum Cryptography for OpenID Connect: Signing Tokens with ML-DSA in Duende IdentityServer

It's possible to sign OpenID Connect and OAuth tokens with post-quantum cryptography in Duende IdentityServer today, as the proof of concept in this article shows. .NET 10 and later includes ML-DSA, the post-quantum signature algorithm standardized by NIST, and `Microsoft.IdentityModel` can sign and validate ML-DSA JWTs. IdentityServer doesn't support ML-DSA yet, but the proof of concept adds it through IdentityServer's extension points.

On December 1, 2026, the NSA asked organizations to accelerate their move to post-quantum cryptography. This article explains what post-quantum cryptography is, what the NSA's advisory and the OpenID Foundation's guidance mean for identity systems. It then shows how we got a complete IdentityServer sample working with ML-DSA signed tokens: [AcmeCorp-IdentityPlayground (`pqc` branch)](https://github.com/maartenba/AcmeCorp-IdentityPlayground/tree/pqc), with an API, a web app and a console client. We also cover the tradeoffs to know about before you start.

> **Important:** This blog post is not a production-ready implementation. It's a proof of concept to show how to use ML-DSA with IdentityServer. Duende does not provide any guarantees or support on the example shown in this post.

## What is post-quantum cryptography (PQC)?

Post-quantum cryptography (PQC) is cryptography that stays secure against an attacker with a large quantum computer. RSA and ECDSA rely on math problems that ordinary computers can't solve in any reasonable time: factoring large numbers, and the discrete logarithm on elliptic curves. A large enough quantum computer could solve both quickly. Nobody has built one yet, and nobody knows when someone will.

PQC algorithms are based on different math problems that quantum computers aren't known to solve efficiently. In 2024, NIST published the first standards:

| Standard | Algorithm | What it does | Replaces |
|---|---|---|---|
| [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | ML-KEM | Agrees on a shared secret (key exchange) | ECDH, Diffie-Hellman |
| [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | **ML-DSA** | Digital signatures | **RSA and ECDSA signatures** |
| [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) | SLH-DSA | Hash-based digital signatures | RSA and ECDSA signatures (conservative choice) |

## Why does post-quantum cryptography matter for identity and tokens?

An OpenID Connect provider issues ID tokens as signed JWTs, and access tokens are often signed JWTs as well. OAuth also allows opaque access tokens, which an API checks by calling the provider's introspection endpoint. Client apps and APIs trust a signed token because they can verify its signature, which today is almost always RSA (`RS256`) or ECDSA (`ES256`). An attacker who can forge that signature can create tokens for any user.

For encryption, the risk starts today. An attacker can record encrypted traffic now and decrypt it once a quantum computer exists, which is known as "harvest now, decrypt later."

For signatures, the risk starts once a quantum computer exists, because only then can signatures be forged. The catch is the migration itself. Changing the signature algorithm in an identity system means updating the identity provider along with every client library, API and relying party, and that takes years.

### How do attackers harvest encrypted traffic and tokens?

Harvesting means recording network traffic and storing it. An attacker doesn't need to break anything to do this. They need a place on the network path between the user and your servers, for example a compromised router or Wi-Fi network, a tapped link at a network provider, or a rerouted internet connection. They keep the encrypted traffic they capture until they can decrypt it.

For an identity system, a recorded connection can contain:

- the user's password or other credentials, as entered on the login page;
- authorization codes, ID tokens, access tokens and refresh tokens;
- client secrets sent to the token endpoint;
- authentication cookies, including any tokens stored in them;
- the personal data that APIs return.

Signing a token doesn't hide its contents. A JWT is only Base64url encoded, so anyone who can read the traffic can read the claims in it, whichever algorithm signed it. ML-DSA token signing therefore doesn't protect against harvesting. Encryption in transit does.

### What is X25519MLKEM768?

A TLS connection starts with a handshake in which the client and server agree on a session key. Classical TLS, including TLS 1.3 without a post-quantum key exchange, agrees on that key with elliptic-curve Diffie-Hellman (ECDHE). A quantum computer could recover the session key from a recorded handshake and then decrypt everything sent over that connection. TLS 1.3 by itself doesn't change this. What changes it is a hybrid key exchange such as `X25519MLKEM768`, which combines classical X25519 with ML-KEM-768 and is standardized in [RFC 10024](https://datatracker.ietf.org/doc/rfc10024/). TLS 1.2 and earlier don't support post-quantum key exchange at all.

Support for `X25519MLKEM768` is already widespread:

- **OpenSSL 3.5** offers and prefers it by default, according to its [release notes](https://openssl.org/news/openssl-3.5-notes.html). In our tests, ASP.NET Core's Kestrel server on Linux with OpenSSL 3.5 negotiated it with no code or configuration changes. A Linux distribution's crypto policy or OpenSSL configuration can override these defaults.
- **Windows** supports it in TLS on Windows 11 and Windows Server 2025 with the July 2026 updates, but it [isn't enabled by default](https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/windows-tls-1-3-and-post-quantum-crypto-faq/4556389). An administrator has to enable it, for example with Group Policy or PowerShell. Microsoft describes the steps for Kestrel in [ASP.NET, Kestrel and Schannel GA with TLS 1.3 Post-Quantum Cryptography](https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/asp-net-kestrel-and-schannel-ga-with-tls-1-3-post-quantum-cryptography/4536649).
- **Browsers** offer it by default in [Chrome](https://security.googleblog.com/2024/09/a-new-path-for-kyber-on-web.html) and Edge from version 131 and in [Firefox](https://www.mozilla.org/en-US/firefox/132.0/releasenotes/) from version 132 on desktop. Apple enabled it [in iOS 26, iPadOS 26, macOS Tahoe 26 and visionOS 26](https://support.apple.com/en-us/122756), including Safari.

Both ends of a connection have to support the same hybrid group. A load balancer or reverse proxy that terminates TLS creates a separate connection to your application, and that connection only gets post-quantum protection if both of its ends support it too. If one side doesn't support it, the connection falls back to a classical group such as X25519.

**If your traffic uses a post-quantum key exchange,** a recorded connection stays unreadable even once quantum computers exist. This holds for every TLS hop, including traffic between a load balancer and the application.

**If your traffic uses only classical key exchange,** connections recorded today can be decrypted later. Access tokens, ID tokens and authorization codes will usually have expired by then, so an attacker can't use them to sign in. Their contents are still exposed, and so are credentials that stay valid much longer, such as passwords, client secrets and refresh tokens that don't expire.

## What does the NSA's December 2026 post-quantum advisory mean for identity systems?

On December 1, 2026, the NSA [advised owners, operators and vendors of National Security Systems](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation) to "immediately accelerate" their transition to post-quantum cryptography. The NSA cites recent cryptographic discoveries and adversaries that are already collecting data to exploit later. The press release and advisory name "harvest now, decrypt later" for encrypted data and "trust now, forge later" for signatures. "Trust now, forge later" means that a signature trusted today, for example on software, firmware or a certificate, can be forged once a quantum computer exists. Anything that must stay trustworthy for years therefore needs post-quantum signatures well before that point.

The NSA asks organizations to prioritize CNSA 2.0, its suite of post-quantum algorithms, and to require it when buying new technology. The NSA also asks organizations to inventory where they depend on public-key algorithms, digital signatures and firmware validation, and plan how to move systems that are already deployed. The NSA also asks for crypto agility, meaning systems that can switch algorithms again later without being rebuilt.

The accompanying advisory, [Immediate Actions to Push Toward Post-Quantum](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), lists concrete steps. They include moving TLS to version 1.3 with post-quantum profiles, setting up certificate authorities that support the new algorithms, applying vendor updates, and asking vendors about the PQC readiness of their products.

The guidance is formally aimed at National Security Systems, and the NSA explicitly addresses vendors alongside owners and operators. In a joint statement, the NSA, CISA and the Office of the National Cyber Director also said these discoveries "do not present an immediate and widespread threat" to current cryptography. For signatures, CNSA 2.0 specifies ML-DSA-87, which the sample below supports through configuration.

The advisory adds urgency to guidance for identity systems that the OpenID Foundation had already published months earlier.

## What does the OpenID Foundation recommend, and what does .NET support?

### The OpenID Foundation: migrate one relying party at a time

The OpenID Foundation's article [Post-Quantum OpenID Connect](https://openid.net/post-quantum-openid-connect/) confirms that ML-DSA can replace RS256 for signing. [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) defines how. It registers the `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` algorithm names, and a new JSON Web Key type, `AKP` (Algorithm Key Pair), which carries the public key in a `pub` member.

The article flags four practical problems:

1. **Size.** Keys and signatures are much larger than RSA's (see the table below) and can exceed size limits along the way, for example in HTTP headers.
2. **Latent bugs.** Some JWT libraries reject a whole JSON Web Key Set (JWKS) when it contains a key type they don't recognize, even though the specification says to ignore such keys. Publishing a single `AKP` key can break clients that never asked for post-quantum tokens.
3. **Library support.** Most JWT libraries can't verify ML-DSA yet. On .NET, `Microsoft.IdentityModel` can.
4. **Crypto agility.** The recommended path is to migrate per relying party. Client metadata such as `id_token_signed_response_alg` lets you move upgraded clients to ML-DSA while everyone else keeps RS256 or ES256.

### Microsoft .NET: the building blocks are in the framework

Duende's [Post-Quantum Cryptography in .NET 10: A Practical Guide](https://duendesoftware.com/blog/20260514-post-quantum-cryptography-in-dotnet-10) walks through the new .NET types: `MLKem`, `MLDsa`, `SlhDsa` and `CompositeMLDsa`. The last one combines a classical and a post-quantum signature.

The guide also describes these platform constraints:

- **Platform support.** PQC in .NET needs Linux with OpenSSL 3.5 or later, or Windows with CNG PQC support. **macOS isn't supported, in .NET 10 or in .NET 11.** Support through Apple's CryptoKit is tracked in [dotnet/runtime#116454](https://github.com/dotnet/runtime/issues/116454), which is currently planned for .NET 12. Check `MLDsa.IsSupported` before you use it.
- **Experimental APIs.** `MLDsa` is marked `[Experimental]` (diagnostic `SYSLIB5006`), so its API may still change.

## How big are ML-DSA keys and signatures?

ML-DSA comes in three parameter sets, all much larger than RSA-2048 or ECDSA P-256:

| Algorithm | Security level | Public key | Signature | Typical use |
|---|---|---|---|---|
| RS256 (RSA-2048) | classical | 256 bytes | 256 bytes | today's default |
| ES256 (P-256) | classical | 64 bytes | 64 bytes | today's compact option |
| **ML-DSA-44** | NIST level 2 | 1,312 bytes | 2,420 bytes | smallest post-quantum option |
| **ML-DSA-65** | NIST level 3 | 1,952 bytes | 3,309 bytes | general signing |
| **ML-DSA-87** | NIST level 5 | 2,592 bytes | 4,627 bytes | highest security, required by CNSA 2.0 |

These sizes are before Base64url encoding, which adds about a third. In our tests, an ML-DSA-65 signed access token was about **4.8 KB**, compared with roughly 1 KB for the same token signed with RS256.

## Can Duende IdentityServer sign tokens with ML-DSA?

Yes, with some extension code. Most of the pieces already exist:

- .NET provides `MLDsa`.
- `Microsoft.IdentityModel` 8.23 and later provides an `MlDsaSecurityKey`, signs and validates `ML-DSA-*` JWTs, and parses `AKP` keys.
- IdentityServer already supports per-client and per-API signing algorithms with `AllowedIdentityTokenSigningAlgorithms` and `AllowedAccessTokenSigningAlgorithms`. This matches the per-relying-party migration the OpenID Foundation recommends.

IdentityServer 8.0.11, the version we used, has four gaps:

| Gap | Effect without a fix |
|---|---|
| Depends on `Microsoft.IdentityModel` 8.19.2 | no ML-DSA support |
| JWKS endpoint skips unknown key types and has no `pub` member | ML-DSA public keys aren't published |
| Automatic key management accepts only RS, PS and ES algorithms | ML-DSA keys don't rotate |
| `at_hash` and `c_hash` take the hash size from the algorithm name | throws for `ML-DSA-65` |

Each of these can be handled through an IdentityServer extension point, as the next section shows.

## How to implement ML-DSA token signing in IdentityServer

The sample, [AcmeCorp-IdentityPlayground on GitHub](https://github.com/maartenba/AcmeCorp-IdentityPlayground/tree/pqc) (`pqc` branch), is a proof of concept with a small but complete system. The post-quantum code lives in [`AcmeCorp.IdentityServer/PostQuantum`](https://github.com/maartenba/AcmeCorp-IdentityPlayground/tree/pqc/AcmeCorp.IdentityServer/PostQuantum). The sample contains:

- **IdentityServer** with ASP.NET Identity and automatic key management;
- **WeatherApi**, which validates JWT access tokens;
- **WeatherApp**, a Razor Pages app using the ASP.NET Core OpenID Connect handler;
- **a console client** using Duende's OidcClient with `private_key_jwt` client authentication.

In the sample, every part works with ML-DSA-65 signed tokens, while RS256 stays the default for anything that hasn't opted in.

### Step 1: Let clients and APIs opt in

Following the OpenID Foundation's guidance, existing clients keep working as before. Relying parties that can verify ML-DSA opt in:

```csharp
// An API that receives ML-DSA signed access tokens
new ApiResource("weatherapi")
{
    Scopes = { "weatherapi.read" },
    AllowedAccessTokenSigningAlgorithms = { "ML-DSA-65" }
};

// A client that receives ML-DSA signed ID tokens
new Client
{
    ClientId = "interactive",
    AllowedGrantTypes = GrantTypes.Code,
    AllowedIdentityTokenSigningAlgorithms = { "ML-DSA-65" },
    // ...
};
```

IdentityServer already picks a signing key that matches the allowed algorithms, so once an ML-DSA key exists, the token pipeline needs nothing else. In the sample, the opt-in is in [`Config.cs`](https://github.com/maartenba/AcmeCorp-IdentityPlayground/blob/pqc/AcmeCorp.IdentityServer/Config.cs), and all post-quantum services are registered by one call to `AddPostQuantumSigning()` in [`PostQuantumExtensions.cs`](https://github.com/maartenba/AcmeCorp-IdentityPlayground/blob/pqc/AcmeCorp.IdentityServer/PostQuantum/PostQuantumExtensions.cs).

The relying parties need `Microsoft.IdentityModel` 8.23 or later. The ASP.NET Core 11 authentication packages still bring in an older version, so the API and the web app pin `Microsoft.IdentityModel.Tokens`, `.JsonWebTokens` and `.Protocols.OpenIdConnect` to 8.25.0. The console client already references `System.IdentityModel.Tokens.Jwt` 8.25.0, which brings in a compatible version.

### Step 2: Publish ML-DSA keys in the JWKS

Clients and APIs download IdentityServer's public keys from its JWKS endpoint. IdentityServer's `DiscoveryResponseGenerator` has a virtual `CreateJwkDocumentAsync` method, which the sample overrides to add each ML-DSA key as an RFC 9964 JWK:

```csharp
public override async Task<IReadOnlyCollection<JsonWebKey>> CreateJwkDocumentAsync(CancellationToken ct)
{
    var webKeys = (await base.CreateJwkDocumentAsync(ct)).ToList();

    // The base implementation skips key types it doesn't know, so add the ML-DSA keys here.
    foreach (var info in await Keys.GetValidationKeysAsync(ct))
    {
        if (info.Key is MlDsaSecurityKey mlDsaKey)
        {
            webKeys.Add(new AkpJsonWebKey
            {
                kty = "AKP",
                use = "sig",
                kid = mlDsaKey.KeyId,
                alg = info.SigningAlgorithm,
                pub = Base64UrlEncoder.Encode(mlDsaKey.MLDsa.ExportMLDsaPublicKey())
            });
        }
    }

    return webKeys;
}
```

Each ML-DSA key then shows up in the JWKS like this:

```json
{ "kty": "AKP", "use": "sig", "alg": "ML-DSA-65", "kid": "…", "pub": "…" }
```

IdentityServer's `JsonWebKey` model has no `pub` member, so `AkpJsonWebKey` is a subclass that adds it. The default JWKS response writer serializes keys by their declared type and would drop `pub`, so the sample replaces it with a writer that serializes by runtime type. Both classes are in [`PostQuantumJwks.cs`](https://github.com/maartenba/AcmeCorp-IdentityPlayground/blob/pqc/AcmeCorp.IdentityServer/PostQuantum/PostQuantumJwks.cs). Discovery then lists `ML-DSA-65` in `id_token_signing_alg_values_supported` automatically.

Given the OpenID Foundation's warning about libraries that reject unknown keys, we tested this ourselves. We parsed a JWKS containing an RSA key and an `AKP` key on macOS, where ML-DSA isn't available. We did this with `Microsoft.IdentityModel` 8.25.0 and with 8.19.2, which predates ML-DSA. Both versions ignored the key they couldn't use and still validated RS256 tokens. Other JWT libraries may behave differently, as the OpenID Foundation's article warns.

### Step 3: Handle `at_hash` and `c_hash`

OpenID Connect defines `at_hash` and `c_hash` as half of a hash of the access token or authorization code, using "the hash algorithm used in the `alg` header." ML-DSA doesn't define such a hash, and Microsoft's OIDC validator can't map one either.

Both claims are optional in the authorization code flow, so a decorator around `ITokenService` leaves them out of ML-DSA signed ID tokens. This is the core of [`PostQuantumTokenService.cs`](https://github.com/maartenba/AcmeCorp-IdentityPlayground/blob/pqc/AcmeCorp.IdentityServer/PostQuantum/PostQuantumTokenService.cs):

```csharp
var credentials = await keys.GetSigningCredentialsAsync(
    request.ValidatedRequest.Client.AllowedIdentityTokenSigningAlgorithms, ct);

if (!PostQuantumAlgorithms.IsPostQuantum(credentials?.Algorithm))
{
    return await inner.CreateIdentityTokenAsync(request, ct);
}

// No hash is defined for ML-DSA, so don't ask IdentityServer to compute at_hash or c_hash.
request.AccessTokenToHash = null;
request.AuthorizationCodeToHash = null;
return await inner.CreateIdentityTokenAsync(request, ct);
```

The file itself also restores both values afterward, so the request object is left unchanged. The implicit and hybrid flows require them, so ML-DSA clients can't use those flows until the specifications define a hash.

### Step 4: Rotate ML-DSA keys with IdentityServer's automatic key management

Signing keys should rotate on a schedule. A new key is announced before it's used, and an old key is kept until the tokens signed with it have expired. IdentityServer's [automatic key management](https://docs.duendesoftware.com/identityserver/fundamentals/key-management) handles this, but only for RSA and EC keys.

A single ML-DSA key loaded from a file would work for signing, but it would never rotate and wouldn't be protected at rest. The sample instead reuses IdentityServer's own key manager, without reflection into private members. It works like this:

- **Slots.** IdentityServer's `KeyManager` can only create RSA and EC keys. The rest of its lifecycle, such as rotation timing, caching, locking, retention and storage, works for any algorithm. So each ML-DSA variant borrows an algorithm name that the key manager knows but that isn't otherwise in use, such as `ES384`. We call that a *slot*, and the key manager runs its normal schedule for it. See [`PostQuantumKeySlot.cs`](https://github.com/maartenba/AcmeCorp-IdentityPlayground/blob/pqc/AcmeCorp.IdentityServer/PostQuantum/PostQuantumKeySlot.cs).
- **A key protector decorator.** When the key manager stores the slot key it just created, an `ISigningKeyProtector` decorator stores an ML-DSA key instead. It saves only the 32-byte seed, protected with ASP.NET Core Data Protection, under the real algorithm name and an RFC 7638 thumbprint as the key ID (`kid`). The placeholder key is thrown away. See [`PostQuantumKeyProtector.cs`](https://github.com/maartenba/AcmeCorp-IdentityPlayground/blob/pqc/AcmeCorp.IdentityServer/PostQuantum/PostQuantumKeyProtector.cs) and [`MLDsaKeyContainer.cs`](https://github.com/maartenba/AcmeCorp-IdentityPlayground/blob/pqc/AcmeCorp.IdentityServer/PostQuantum/MLDsaKeyContainer.cs).
- **A key manager decorator.** An `IKeyManager` decorator replaces slot keys with their ML-DSA keys before IdentityServer's signing and validation services see them. It's the `PostQuantumKeyProjection` class in `PostQuantumKeySlot.cs`.
- **A startup check.** Before the server accepts requests, a hosted service runs a throw-away key manager against an in-memory store. If an IdentityServer upgrade changes the behavior the slots depend on, startup fails with a clear message instead of signing incorrectly. See [`PostQuantumStartup.cs`](https://github.com/maartenba/AcmeCorp-IdentityPlayground/blob/pqc/AcmeCorp.IdentityServer/PostQuantum/PostQuantumStartup.cs).

The key protector decorator is where the swap happens:

```csharp
public SerializedKey Protect(KeyContainer key)
{
    if (slots.BySlotName(key.Algorithm) is not { } slot)
    {
        return inner.Protect(key); // RSA and EC keys: IdentityServer's own protector
    }

    // Generate an ML-DSA key and store it in place of the placeholder key.
    var mlDsaKey = MLDsaKeyContainer.Generate(slot.Algorithm, key.Created);
    key.Id = mlDsaKey.Id;
    slots.Remember(mlDsaKey);

    var json = JsonSerializer.Serialize(mlDsaKey);
    return new SerializedKey
    {
        Version = 1,
        Id = mlDsaKey.Id,
        Created = mlDsaKey.Created,
        Algorithm = mlDsaKey.Algorithm, // "ML-DSA-65", not the slot name
        DataProtected = options.DataProtectKeys,
        Data = options.DataProtectKeys ? _protector.Protect(json) : json
    };
}
```

ML-DSA keys now live in the same `ISigningKeyStore` as the RSA keys, whether that's the file system store or the Entity Framework operational store. They follow the same `KeyManagementOptions` timeline and rotate with zero downtime. Configuration takes a few lines in `appsettings.json`:

```json
"PostQuantum": {
  "Enabled": true,
  "Algorithms": [ "ML-DSA-65" ]
}
```

To run two variants side by side during a migration, list both, for example `ML-DSA-65` and `ML-DSA-87`.

## Does it work end to end?

Yes. We ran everything in Docker on Linux with OpenSSL 3.5:

- **WeatherApi** accepts ML-DSA-65 access tokens and rejects tampered ones.
- **WeatherApp** signs users in, validates the ML-DSA ID token, calls the userinfo endpoint and calls the API.
- **The console client** authenticates with an RS256-signed client assertion (`private_key_jwt`), calls the API and refreshes tokens. It receives ML-DSA-65 signed tokens, but it doesn't verify the ID token's signature itself, because it gets the token directly from the token endpoint over TLS. The API verifies the access token.
- **Clients that haven't opted in** still get RS256 tokens.

We also ran a rotation test with short intervals: 40-second rotation, 10-second propagation and 20-second retention. During that test:

- each new key appeared in the JWKS before it was used;
- old and new keys validated side by side;
- retired keys disappeared from the JWKS and from the store;
- each of 54 consecutive tokens validated against the JWKS fetched at that moment.

A restart test changed the configuration between starts. ML-DSA keys survived restarts. ML-DSA-87 ran next to ML-DSA-65, and turning the feature off and back on picked up the same key again.

## How do ML-DSA tokens affect cookies?

Larger tokens mean larger cookies in web apps that keep tokens in their authentication cookie. This is common with the ASP.NET Core OpenID Connect handler: with `SaveTokens = true`, the ID token, access token and refresh token are stored in the encrypted authentication cookie. The sample's web app, WeatherApp, uses this setting. ASP.NET Core splits a large cookie into chunks automatically, so sign-in kept working. We measured the WeatherApp cookie with both signing algorithms:

| Tokens in the cookie | Cookie chunks | Total cookie size |
|---|---|---|
| RS256 | 2 | about 4.2 KB |
| ML-DSA-65 | 4 | about 15.1 KB |

The browser sends that cookie with every request to the app. Kestrel accepts up to 32 KB of request headers by default, but reverse proxies and load balancers in front of your app can have lower limits. IdentityServer's own cookies stay small, because they don't contain tokens.

### Keep tokens on the server with server-side sessions

Server-side sessions keep tokens out of the cookie. With server-side sessions, the session data, including the tokens, is stored on the server, and the cookie only carries a session identifier. The cookie stays small with any signing algorithm, and you can also see and revoke active sessions.

- **Duende BFF.** For browser-based apps, the [Duende Backend for Frontend (BFF) security framework](https://duendesoftware.com/products/capabilities/backend-for-frontend) has built-in support for [server-side sessions](https://docs.duendesoftware.com/bff/fundamentals/session/server-side-sessions/). The BFF keeps tokens on the server, so they never reach the browser, and it also handles token refresh and back-channel logout.
- **IdentityServer.** IdentityServer has its own [server-side sessions](https://docs.duendesoftware.com/identityserver/ui/server-side-sessions/) for the session at the identity provider. The sample's IdentityServer has them enabled, which is why its session cookie only contains an identifier. They also enable session management features such as listing and ending a user's sessions.
- **Plain ASP.NET Core.** If you use the cookie handler directly, set [`CookieAuthenticationOptions.SessionStore`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.authentication.cookies.cookieauthenticationoptions.sessionstore) to an `ITicketStore` implementation, for example one backed by a distributed cache. The cookie then holds only a key, and the authentication ticket with its tokens stays on the server.

## How do I try ML-DSA on macOS?

.NET doesn't support ML-DSA on macOS yet. We checked on .NET 11 and macOS 27, where `MLDsa.IsSupported` returns `false`. On a Mac, the sample IdentityServer logs a warning and issues RS256 tokens. To try ML-DSA locally, run IdentityServer in a Linux container. The .NET Alpine images include OpenSSL 3.5, so PQC works there without extra setup.

With Docker Desktop running, clone the sample:

```bash
git clone --branch pqc https://github.com/maartenba/AcmeCorp-IdentityPlayground.git
cd AcmeCorp-IdentityPlayground
```

Then start IdentityServer in a container:

```bash
docker run --rm -it -p 5055:5000 -v "$PWD":/src:ro \
  mcr.microsoft.com/dotnet/sdk:11.0-alpine \
  sh -c 'cp -r /src /app && rm -rf /app/*/bin /app/*/obj &&
         cd /app/AcmeCorp.IdentityServer &&
         dotnet run --urls http://0.0.0.0:5000'
```

Some details about this command:

- **Read-only mount.** The source is mounted read-only and copied inside the container, so the container's build output and generated keys stay out of your Mac's `bin`, `obj` and `keys` folders.
- **Port 5055.** The command maps to port 5055 on the host, because macOS's AirPlay Receiver usually occupies port 5000.
- **Plain HTTP.** IdentityServer runs over HTTP, so you don't need development certificates inside the container. Only do this for local experiments.
- **Keys don't persist.** The keys live only in the container. To keep them across restarts, mount a volume on `/app/AcmeCorp.IdentityServer/keys`.

Once it's running, check the result from a second terminal:

```bash
# Discovery should list ML-DSA-65 next to RS256
curl -s http://localhost:5055/.well-known/openid-configuration | grep -o '"id_token_signing_alg_values_supported":[^]]*]'

# The JWKS should contain an RSA key and an AKP key
curl -s http://localhost:5055/.well-known/openid-configuration/jwks

# Request an access token for the sample's weather API, using the sample's machine-to-machine client.
# The token's header shows "alg":"ML-DSA-65"
curl -s -d grant_type=client_credentials -d client_id=m2m.client \
  -d client_secret=511536EF-F270-4058-80CA-1C89C192F69A -d scope=weatherapi.read \
  http://localhost:5055/connect/token
```

When we ran this on an Apple Silicon Mac, discovery returned `["RS256," "ML-DSA-65"]` and the JWKS contained an `RSA` key and an `AKP` key. The access token header contained `"alg":"ML-DSA-65"` and `"typ":"at+jwt"`, along with the key's `kid`, and the token was about 4.8 KB long.

The API and the clients also need ML-DSA support to validate tokens, so run them in Linux containers as well. Point their authority at the IdentityServer container, using HTTP for local testing only.

## What are the tradeoffs and limitations?

The sample is a proof of concept. IdentityServer doesn't include this as a feature, and Duende doesn't support it. The proof of concept has these limits:

- **Platform.** ML-DSA needs Linux with OpenSSL 3.5 or later, or Windows with CNG PQC. macOS isn't supported in .NET 11, and support is currently planned for .NET 12. Every IdentityServer node needs a supported platform, as does every API or client that verifies ML-DSA signatures.
- **Experimental APIs.** `MLDsa` is `[Experimental]` in .NET, and so is the hybrid `CompositeMLDsa`. The APIs may still change.
- **Token size.** An ML-DSA-65 token is about 4.8 KB. In the sample web app, the authentication cookie grows from about 4.2 KB to about 15.1 KB, which can exceed the header size limits of some reverse proxies. [Server-side sessions](#keep-tokens-on-the-server-with-server-side-sessions) keep tokens out of the cookie.
- **Relying-party readiness.** Every API and client that verifies ML-DSA signatures needs a library that supports them. On .NET, that currently means pinning `Microsoft.IdentityModel` 8.23 or later. For other languages, check the support table in the OpenID Foundation's article, because many popular libraries have no plans yet.
- **Publishing an `AKP` key affects every client.** All clients download it from the JWKS, including those that never opt in. `Microsoft.IdentityModel` handles this correctly, but other libraries may not.
- **No `at_hash` or `c_hash`.** ML-DSA clients must use the authorization code flow until the specifications define a hash.
- **Dependence on IdentityServer internals.** The key management code uses only public types and no private reflection. It does rely on undocumented behavior of IdentityServer 8.0.11's key manager. The startup check stops IdentityServer with a clear message if an upgrade changes that behavior.
- **Slots have side effects.** Each ML-DSA variant uses one unused RS, PS or ES algorithm name, and each rotation generates one throw-away classical key. Adding any signing algorithm also makes IdentityServer create fresh keys for all algorithms, which is standard IdentityServer behavior.
- **Turning the feature off takes effect immediately.** When the feature is disabled, ML-DSA keys are no longer published, so outstanding ML-DSA tokens stop validating. The keys stay in the store and are reused when you turn the feature back on.
- **No hybrid signatures yet.** The sample signs with ML-DSA alone. Composite signatures, which combine a classical and a post-quantum signature, become an option once the JOSE specifications and libraries settle.
- **Token signing doesn't cover TLS.** The OpenID Foundation and the NSA both stress post-quantum TLS, because it protects against "harvest now, decrypt later."

## What do the OpenID Foundation and the NSA say about planning a migration?

Both sources describe steps that also apply to identity systems:

- **Inventory.** The NSA asks organizations to inventory where they depend on public-key algorithms and digital signatures. In an identity system, that includes token signing, client authentication, TLS certificates and SAML.
- **TLS.** Both organizations treat post-quantum TLS as the defense against "harvest now, decrypt later."
- **Relying parties.** The OpenID Foundation points out that clients and APIs need JWT libraries that support ML-DSA and that ignore `AKP` keys they can't use.
- **One relying party at a time.** The OpenID Foundation describes moving clients to ML-DSA one at a time with client metadata, while the others keep RS256 or ES256.
- **Crypto agility.** The NSA asks for systems that can change algorithms again later.

Our team is still looking into formalizing guidance for Duende IdentityServer, and we'll keep you updated.

## Frequently asked questions

**What does the NSA's post-quantum advisory mean for OAuth and OpenID Connect?**
The advisory asks organizations to inventory where they depend on public-key algorithms and digital signatures, and to move to CNSA 2.0. In an OAuth or OpenID Connect deployment, that includes the TLS connections between users, clients, APIs and the identity provider, and the signatures on ID tokens and JWT access tokens. TLS can use a hybrid post-quantum key exchange today. Token signatures can move to ML-DSA as relying parties add support, as the proof of concept in this article shows.

**What is CNSA 2.0?**
CNSA 2.0 is the NSA's Commercial National Security Algorithm Suite 2.0, the set of quantum-resistant algorithms required for US National Security Systems. For TLS and signatures, [Microsoft summarizes it](https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/windows-tls-1-3-and-post-quantum-crypto-faq/4556389) as ML-KEM-1024 for key establishment, ML-DSA-87 for digital signatures, SHA-384 or SHA-512 for hashing, and AES-256 for encryption. Its formal scope is National Security Systems, but vendors and other organizations also use it as a planning target.

**What is "trust now, forge later"?**
"Trust now, forge later" is the signature counterpart of "harvest now, decrypt later." Data signed today with RSA or ECDSA, such as software, firmware or certificates, is trusted for as long as the signature is valid. Once a quantum computer can forge those signatures, an attacker could create fake signed data that systems still trust. The NSA names this risk in its December 2026 advisory.

**Is ML-DSA the same as CRYSTALS-Dilithium?**
ML-DSA is the standardized version of CRYSTALS-Dilithium, published by NIST as FIPS 204 in 2024.

**Which ML-DSA variants exist?**
Duende's .NET 10 guide lists ML-DSA-65 for general signing. ML-DSA-44 has the smallest keys and signatures. CNSA 2.0 specifies ML-DSA-87. The sample supports all three.

**Does post-quantum token signing protect against "harvest now, decrypt later"?**
No. That attack targets encrypted traffic, which is why the NSA and the OpenID Foundation stress post-quantum TLS. For signatures, the NSA describes a related risk called "trust now, forge later." Anything that must stay trustworthy for years, such as roots of trust or signed firmware, needs post-quantum signatures early. Access and ID tokens usually expire within minutes or hours. For tokens, the reason to start now is that the migration takes years.

**Do I have to switch all clients at once?**
No. IdentityServer can sign tokens per client and per API, so you can move one relying party at a time while others keep RS256.

**Does ML-DSA work in .NET on macOS?**
Not in .NET 10 or .NET 11. Use Docker with a Linux image, as shown above.

**Will Duende IdentityServer support ML-DSA natively?**
IdentityServer 8.0.11 doesn't include ML-DSA support. The proof of concept in this article shows that its extension points make it possible today. Our team is still looking into this, and we'll keep you updated.

## Conclusion: PQC in Duende IdentityServer is possible today

NIST has standardized ML-DSA, and RFC 9964 defines how to use it in JWTs. .NET includes it, and `Microsoft.IdentityModel` signs and validates it.

Outside .NET, many JWT libraries can't verify ML-DSA yet. The NSA's December 2026 advisory asks organizations to start preparing anyway.

Duende IdentityServer has no built-in ML-DSA support yet. In the sample, we added it with a custom discovery response generator and JWKS writer, a token service decorator, and decorators on the key protector and key manager. Clients and APIs opt in to post-quantum signed tokens one at a time, and IdentityServer's own automatic key management rotates and stores the ML-DSA keys, including in the operational store. Clients that haven't opted in get the same tokens as before.

Through IdentityServer's extensibility, it's possible to sign tokens with post-quantum cryptography in Duende IdentityServer today, as this proof of concept shows.