namespace AcmeCorp.IdentityServer.PostQuantum;

/// <summary>
/// Options for post-quantum (ML-DSA) token signing. Bound from the "PostQuantum" configuration section.
/// Keys are created, rotated, stored and retired by IdentityServer's automatic key management, using
/// <c>IdentityServerOptions.KeyManagement</c> and the registered <c>ISigningKeyStore</c>.
/// </summary>
public class PostQuantumOptions
{
    public const string SectionName = "PostQuantum";

    /// <summary>
    /// Enables ML-DSA signing. When the platform has no ML-DSA support (see <c>MLDsa.IsSupported</c>:
    /// OpenSSL 3.5+ on Linux, or Windows CNG with PQC), the feature is skipped with a warning.
    /// </summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// JOSE algorithm names to manage keys for: "ML-DSA-44", "ML-DSA-65" (default) and/or "ML-DSA-87".
    /// The first one is the one clients opt in to. To move to another variant without breaking tokens that are
    /// still in use, list both for one rotation period, then remove the old one. Empty means ML-DSA-65.
    /// (No default items: the configuration binder appends to a list instead of replacing it.)
    /// </summary>
    public List<string> Algorithms { get; set; } = [];

    /// <summary>
    /// Directory of the key store used by earlier versions of this sample. Keys found there are copied into
    /// IdentityServer's key store at startup (same kid, same creation date), then the directory is renamed.
    /// </summary>
    public string LegacyKeyPath { get; set; } = Path.Combine("keys", "pqc");
}

public static class PostQuantumAlgorithms
{
    public const string MLDsa44 = "ML-DSA-44";
    public const string MLDsa65 = "ML-DSA-65";
    public const string MLDsa87 = "ML-DSA-87";

    public static bool IsPostQuantum(string? algorithm) =>
        algorithm is MLDsa44 or MLDsa65 or MLDsa87;
}
