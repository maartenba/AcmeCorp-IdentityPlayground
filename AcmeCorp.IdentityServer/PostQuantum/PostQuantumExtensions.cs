using System.Security.Cryptography;
using Duende.IdentityServer.Configuration;
using Duende.IdentityServer.Endpoints.Results;
using Duende.IdentityServer.Hosting;
using Duende.IdentityServer.ResponseHandling;
using Duende.IdentityServer.Services;
using Duende.IdentityServer.Services.KeyManagement;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace AcmeCorp.IdentityServer.PostQuantum;

public static class PostQuantumExtensions
{
    /// <summary>
    /// Adds managed ML-DSA (post-quantum) signing alongside the existing keys. Call after <c>AddIdentityServer()</c>.
    /// Clients opt in with <c>AllowedIdentityTokenSigningAlgorithms</c>; API resources with
    /// <c>AllowedAccessTokenSigningAlgorithms</c>.
    /// </summary>
    public static IIdentityServerBuilder AddPostQuantumSigning(
        this IIdentityServerBuilder builder, IConfiguration configuration)
    {
        var services = builder.Services;
        var algorithms = GetActiveAlgorithms(configuration);
        if (algorithms.Count == 0)
        {
            // Leave ML-DSA keys in a shared key store alone instead of logging errors for them.
            services.Decorate<ISigningKeyProtector>((_, inner) => new InertPostQuantumKeyProtector(inner));
            return builder;
        }

        services.AddSingleton(GetOptions(configuration));
        services.PostConfigure<IdentityServerOptions>(o => PostQuantumKeySlots.Configure(o.KeyManagement, algorithms));
        services.AddSingleton(sp => new PostQuantumKeySlots(sp.GetRequiredService<KeyManagementOptions>()));
        services.Decorate<ISigningKeyProtector>((sp, inner) => new PostQuantumKeyProtector(
            inner, sp.GetRequiredService<PostQuantumKeySlots>(), sp.GetRequiredService<KeyManagementOptions>(),
            sp.GetRequiredService<IDataProtectionProvider>()));
        services.Decorate<IKeyManager>((sp, inner) =>
            new PostQuantumKeyProjection(inner, sp.GetRequiredService<PostQuantumKeySlots>()));
        services.Decorate<ITokenService>((sp, inner) =>
            new PostQuantumTokenService(inner, sp.GetRequiredService<IKeyMaterialService>()));
        services.AddHostedService<PostQuantumStartup>();

        // Publish the ML-DSA keys (kty "AKP", RFC 9964) in the JWKS.
        services.Replace(ServiceDescriptor.Transient<IDiscoveryResponseGenerator, PostQuantumDiscoveryResponseGenerator>());
        services.Replace(ServiceDescriptor.Transient<IHttpResponseWriter<JsonWebKeysResult>,
            PostQuantumJsonWebKeysHttpWriter>());

        return builder;
    }

    /// <summary>The ML-DSA algorithm clients opt in to (the first configured one), or null when inactive.</summary>
    public static string? GetActiveAlgorithm(IConfiguration configuration) =>
        GetActiveAlgorithms(configuration).FirstOrDefault();

    /// <summary>
    /// The configured ML-DSA algorithms when the feature is enabled and the platform supports it, otherwise empty.
    /// Use it to decide which clients / API resources opt in, so a platform without ML-DSA keeps working with RSA.
    /// </summary>
    public static IReadOnlyList<string> GetActiveAlgorithms(IConfiguration configuration)
    {
        var options = GetOptions(configuration);
        if (!options.Enabled)
        {
            return [];
        }

        var algorithms = options.Algorithms.Count > 0 ? options.Algorithms.Distinct().ToArray() : [PostQuantumAlgorithms.MLDsa65];
        foreach (var algorithm in algorithms)
        {
            _ = MLDsaKeyContainer.ToMLDsaAlgorithm(algorithm); // fails fast on a typo
        }

        if (!MLDsa.IsSupported)
        {
            // .NET 10/11 needs OpenSSL 3.5+ (Linux) or Windows CNG PQC; macOS is not supported yet.
            if (!_warned)
            {
                _warned = true;
                Console.Error.WriteLine(
                    "WARNING: ML-DSA is not supported on this platform; post-quantum signing is disabled.");
            }

            return [];
        }

        return algorithms;
    }

    private static bool _warned;

    private static PostQuantumOptions GetOptions(IConfiguration configuration) =>
        configuration.GetSection(PostQuantumOptions.SectionName).Get<PostQuantumOptions>() ?? new PostQuantumOptions();

    /// <summary>Replaces <typeparamref name="T"/> with a decorator, keeping the original lifetime.</summary>
    private static void Decorate<T>(this IServiceCollection services, Func<IServiceProvider, T, T> decorator)
        where T : class
    {
        var original = services.Last(d => d.ServiceType == typeof(T));
        services.Remove(original);

        services.Add(new ServiceDescriptor(typeof(T), sp =>
        {
            var inner = original.ImplementationFactory != null
                ? original.ImplementationFactory(sp)
                : original.ImplementationInstance
                  ?? ActivatorUtilities.CreateInstance(sp, original.ImplementationType!);
            return decorator(sp, (T)inner);
        }, original.Lifetime));
    }
}
