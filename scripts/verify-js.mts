// a2a-js verifier against the dual-signed vectors. Resolver looks the kid up in a JWKS.
import * as jose from '../sdks/a2a-js/node_modules/jose/dist/webapi/index.js';
import { readFileSync } from 'node:fs';
import { verifyAgentCardSignature } from '../sdks/a2a-js/src/signature.ts';

const dir = new URL('../vectors/', import.meta.url).pathname;
const load = (n: string) => JSON.parse(readFileSync(dir + n, 'utf8'));
const cards = ['card-es256-only.json', 'card-mldsa44-only.json', 'card-es256-then-mldsa44.json', 'card-mldsa44-then-es256.json', 'card-es256-broken-mldsa44-good.json'];
console.debug = () => {};
for (const jwksName of ['jwks-es256-only.json', 'jwks-both.json']) {
  const jwks = load(jwksName);
  // Mode 1: return the JWK by kid (the documented pattern).
  const byKid = async (kid: string) => {
    const k = jwks.keys.find((k: any) => k.kid === kid);
    if (!k) throw new Error('no key ' + kid);
    return k;
  };
  // Mode 2: jose's own JWKS helper.
  const local = jose.createLocalJWKSet(jwks);
  const viaSet = async (kid: string) => {
    const k = jwks.keys.find((k: any) => k.kid === kid);
    return local({ alg: k?.alg ?? 'ES256', kid } as any, undefined as any);
  };
  for (const [mode, fn] of [['jwk-by-kid', byKid], ['createLocalJWKSet', viaSet]] as const) {
    for (const c of cards) {
      let r = 'PASS';
      try { await verifyAgentCardSignature(fn as any)(load(c)); } catch (e: any) { r = 'FAIL ' + e.message; }
      console.log(`js | ${jwksName} | ${mode} | ${c} | ${r}`);
    }
  }
}
