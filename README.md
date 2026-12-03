# Post-quantum Agent Card signatures: A2A SDK interop

Can an A2A Agent Card carry an ML-DSA signature next to a classical one without breaking today's verifiers? I signed one test card with ES256 and ML-DSA-44 and ran it through the Agent Card verifier of every A2A SDK that has one.

Context: [a2aproject/A2A#2414](https://github.com/a2aproject/A2A/issues/2414) proposes post-quantum JWS algorithms for `AgentCardSignature`, relying on older verifiers skipping a signature they cannot check. This repo tests that assumption.

## Results

| SDK (commit) | ES256, then ML-DSA-44 | ML-DSA-44, then ES256 | ML-DSA-44 only | broken ES256 + good ML-DSA-44 |
|---|---|---|---|---|
| a2a-js `8efced5` (jose 6.2.3) | verifies | verifies | verifies | verifies |
| a2a-python `1ff3d93` (PyJWT 2.15.1) | verifies | verifies | rejected | rejected |
| a2a-go `4c0228a` | verifies | verifies | rejected | rejected |
| a2a-dotnet, PR [#637](https://github.com/a2aproject/a2a-dotnet/pull/637) `ba7a76b` | verifies | verifies | rejected | rejected |
| a2a-java `2e258a9a` | no Agent Card verifier | | | |

- Every SDK with a verifier skips the signature it cannot check and accepts the card on the other one, in both orders.
- Publishing the ML-DSA key (`kty: AKP`) in the same JWKS as the EC key breaks EC key lookup in none of them, whether the AKP key is listed first or last.
- Only a2a-js verifies ML-DSA, because jose 6.2.3 supports it. PyJWT 2.15.1 has no ML-DSA algorithm (the `cryptography` 48 package it uses does have ML-DSA). a2a-go accepts ES256/384/512, RS256/384/512 and EdDSA; the a2a-dotnet PR accepts ES, RS and PS 256/384/512.
- Size: the ES256-only card is 764 bytes as compact JSON; adding one ML-DSA-44 signature makes it 4,162 bytes.
- The ML-DSA-44 signature also verifies independently with Go 1.27 `crypto/mldsa` over the canonical payload (`go/main.go`, first line of `results/go.txt`).

Each row is backed by the per-key-lookup output in [`results/`](results/).

## What the vectors are

All keys are test keys made for this repo. Never trust them for anything else.

| File | Contents |
|---|---|
| `vectors/card-unsigned.json` | The test card |
| `vectors/canonical-payload.json` | Its RFC 8785 form with `signatures` excluded (the JWS payload) |
| `vectors/card-es256-only.json` | One ES256 signature, `kid ec-1` |
| `vectors/card-mldsa44-only.json` | One ML-DSA-44 signature, `kid mldsa-1` |
| `vectors/card-es256-then-mldsa44.json`, `card-mldsa44-then-es256.json` | Both signatures, in each order |
| `vectors/card-es256-broken-mldsa44-good.json` | ES256 signature altered, ML-DSA-44 intact |
| `vectors/jwks-es256-only.json`, `jwks-both.json`, `jwks-mldsa44-first.json` | Key sets |
| `vectors/private-keys.json` | The two private keys (test only) |

Signatures were made with the a2a-js SDK's own `generateAgentCardSignature`. ML-DSA follows [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964): `alg` `ML-DSA-44`, pure ML-DSA with an empty context, public key as an `AKP` JSON Web Key. Every protected header carries `alg`, `kid`, `typ: JOSE` and `jku`.

## How each SDK was driven

| SDK | Verifier | Key lookup |
|---|---|---|
| a2a-js | `verifyAgentCardSignature` | JWK by `kid`; also `jose.createLocalJWKSet` |
| a2a-python | `create_signature_verifier`, `algorithms` `[ES256]` and `[ES256, ML-DSA-44]` | the SDK sample's `JwksKeyProvider` over `PyJWKSet`; also a plain `PyJWK` by `kid` |
| a2a-go | `agentcard.Resolver` with `a2acrypto.Verifier`, card served over `httptest` | `a2acrypto.JWKSKeyResolver` with the `jku` allowlisted |
| a2a-dotnet | `AgentCardSigning.VerifyAsync` on the card JSON | JWK by `kid` through `AgentCardSigning.ImportPublicJsonWebKey` |

## Reproduce

Needs Node 24 or later, [uv](https://docs.astral.sh/uv/), Go 1.27 or later and the .NET 10 SDK.

```bash
./fetch-sdks.sh   # clones each SDK at the commit above into ./sdks
./run-all.sh      # writes results/*.txt
```

To make fresh keys and signatures: `(cd sdks/a2a-js && npx tsx ../../scripts/make-vectors.mts ../../vectors)`.

The results were produced on macOS (arm64) with Node 26.13, Python 3.12, Go 1.27.4 and the .NET 11 runtime (the .NET project targets net10.0 and runs with roll-forward). On macOS `MLDsa.IsSupported` is false in .NET, which does not affect these results because the a2a-dotnet PR has no ML-DSA path.

## License

Apache-2.0, the same as the A2A SDKs.
