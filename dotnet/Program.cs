// a2a-dotnet (PR #637 branch) verifier against the dual-signed vectors.
using System.Security.Cryptography;
using System.Text.Json;
using A2A;

var dir = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../../vectors"));
Console.WriteLine($"MLDsa derives from AsymmetricAlgorithm: {typeof(AsymmetricAlgorithm).IsAssignableFrom(typeof(MLDsa))}; MLDsa.IsSupported: {MLDsa.IsSupported}");
string[] cards = ["card-es256-only.json", "card-mldsa44-only.json", "card-es256-then-mldsa44.json", "card-mldsa44-then-es256.json", "card-es256-broken-mldsa44-good.json"];
foreach (var jw in new[] { "jwks-es256-only.json", "jwks-both.json", "jwks-mldsa44-first.json" })
{
    using var jwks = JsonDocument.Parse(File.ReadAllText(Path.Combine(dir, jw)));
    // Resolver: find the JWK by kid, import with the SDK helper (EC/RSA only).
    AgentCardKeyResolver byKid = (req, ct) =>
    {
        foreach (var k in jwks.RootElement.GetProperty("keys").EnumerateArray())
            if (k.GetProperty("kid").GetString() == req.KeyId)
                return ValueTask.FromResult<AsymmetricAlgorithm?>(AgentCardSigning.ImportPublicJsonWebKey(k));
        return ValueTask.FromResult<AsymmetricAlgorithm?>(null);
    };
    foreach (var c in cards)
    {
        var json = File.ReadAllText(Path.Combine(dir, c));
        string r;
        try
        {
            using var doc = JsonDocument.Parse(json);
            var res = await AgentCardSigning.VerifyAsync(doc.RootElement, byKid);
            r = res.IsVerified ? $"PASS (kid {res.KeyId})" : "FAIL " + string.Join(" / ", res.Errors);
        }
        catch (Exception e) { r = $"THROW {e.GetType().Name}: {e.Message}"; }
        Console.WriteLine($"dotnet | {jw} | ImportPublicJsonWebKey-by-kid | {c} | {r}");
    }
}
