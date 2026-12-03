// Builds a test Agent Card signed with ES256 and ML-DSA-44 (RFC 9964) using
// the a2a-js SDK's own signer, plus a JWKS that publishes both keys.
// Run: (cd sdks/a2a-js && npx tsx ../../scripts/make-vectors.mts ../../vectors)
import * as jose from '../sdks/a2a-js/node_modules/jose/dist/webapi/index.js';
import { writeFileSync, mkdirSync } from 'node:fs';
import { generateAgentCardSignature, canonicalizeAgentCard } from '../sdks/a2a-js/src/signature.ts';

const out = process.argv[2] ?? 'vectors';
mkdirSync(out, { recursive: true });
const JKU = 'https://agent.example.com/.well-known/jwks.json';

const card: any = {
  name: 'PQ Test Merchant Agent',
  description: 'Test card for dual ES256 + ML-DSA-44 signatures',
  version: '1.0.0',
  supportedInterfaces: [{ url: 'https://agent.example.com/a2a', protocolBinding: 'JSONRPC', protocolVersion: '1.0' }],
  provider: { organization: 'Example', url: 'https://example.com' },
  capabilities: { streaming: true },
  defaultInputModes: ['text/plain'],
  defaultOutputModes: ['text/plain'],
  skills: [{ id: 'checkout', name: 'Checkout', description: 'Places an order', tags: ['commerce'] }],
};

const ec = await jose.generateKeyPair('ES256', { extractable: true });
const pq = await jose.generateKeyPair('ML-DSA-44', { extractable: true });
const ecPub = { ...(await jose.exportJWK(ec.publicKey)), kid: 'ec-1', alg: 'ES256', use: 'sig' };
const pqPub = { ...(await jose.exportJWK(pq.publicKey)), kid: 'mldsa-1', alg: 'ML-DSA-44', use: 'sig' };
const ecPriv = { ...(await jose.exportJWK(ec.privateKey)), kid: 'ec-1', alg: 'ES256' };
const pqPriv = { ...(await jose.exportJWK(pq.privateKey)), kid: 'mldsa-1', alg: 'ML-DSA-44' };

const signEc = generateAgentCardSignature(ec.privateKey, { alg: 'ES256', kid: 'ec-1', typ: 'JOSE', jku: JKU });
const signPq = generateAgentCardSignature(pq.privateKey, { alg: 'ML-DSA-44', kid: 'mldsa-1', typ: 'JOSE', jku: JKU });

const ecOnly = await signEc(card);
const pqOnly = await signPq(card);
const ecFirst = { ...card, signatures: [ecOnly.signatures[0], pqOnly.signatures[0]] };
const pqFirst = { ...card, signatures: [pqOnly.signatures[0], ecOnly.signatures[0]] };
// ES256 broken, ML-DSA good: tells whether an SDK can verify ML-DSA at all.
const badEc = { ...ecOnly.signatures[0], signature: ecOnly.signatures[0].signature.replace(/^./, (c: string) => (c === 'A' ? 'B' : 'A')) };
const pqGoodEcBad = { ...card, signatures: [badEc, pqOnly.signatures[0]] };

const w = (n: string, v: unknown) => writeFileSync(`${out}/${n}`, JSON.stringify(v, null, 2) + '\n');
w('card-unsigned.json', card);
w('card-es256-only.json', ecOnly);
w('card-mldsa44-only.json', pqOnly);
w('card-es256-then-mldsa44.json', ecFirst);
w('card-mldsa44-then-es256.json', pqFirst);
w('card-es256-broken-mldsa44-good.json', pqGoodEcBad);
w('jwks-es256-only.json', { keys: [ecPub] });
w('jwks-both.json', { keys: [ecPub, pqPub] });
w('jwks-mldsa44-first.json', { keys: [pqPub, ecPub] });
w('private-keys.json', { note: 'TEST KEYS ONLY', keys: [ecPriv, pqPriv] });
writeFileSync(`${out}/canonical-payload.json`, canonicalizeAgentCard(card));
console.log('ML-DSA-44 signature bytes:', Buffer.from(pqOnly.signatures[0].signature, 'base64url').length,
  ' AKP pub bytes:', Buffer.from((pqPub as any).pub, 'base64url').length);
console.log('wrote', out);
