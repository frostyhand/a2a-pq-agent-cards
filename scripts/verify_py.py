"""a2a-python verifier against the dual-signed vectors.

Run with sdks/a2a-python/.venv/bin/python (not -I: needs the samples dir on sys.path).
"""
import json, sys, pathlib
HERE = pathlib.Path(__file__).resolve().parent.parent
SDK = HERE / 'sdks/a2a-python'
sys.path.insert(0, str(SDK / 'samples'))
from google.protobuf import json_format
from jwt.api_jwk import PyJWK, PyJWKSet
from jwt.exceptions import PyJWKError
from a2a.types import AgentCard
from a2a.utils.signing import create_signature_verifier
from agent_card_signing import JwksKeyProvider

JKU = 'https://agent.example.com/.well-known/jwks.json'
V = HERE / 'vectors'
cards = ['card-es256-only.json', 'card-mldsa44-only.json', 'card-es256-then-mldsa44.json',
         'card-mldsa44-then-es256.json', 'card-es256-broken-mldsa44-good.json']

def naive_provider(jwks):
    # Look the JWK up by kid and build a PyJWK (common hand-written pattern).
    def p(kid, jku):
        for k in jwks['keys']:
            if k.get('kid') == kid:
                return PyJWK(k)
        raise PyJWKError('no key ' + str(kid))
    return p

for jwks_name in ['jwks-es256-only.json', 'jwks-both.json', 'jwks-mldsa44-first.json']:
    jwks = json.loads((V / jwks_name).read_text())
    try:
        sample = JwksKeyProvider({JKU: PyJWKSet.from_dict(jwks)})
    except Exception as e:  # noqa: BLE001
        sample = e
    for mode, prov in [('sample-JwksKeyProvider', sample), ('PyJWK-by-kid', naive_provider(jwks))]:
        for algs in (['ES256'], ['ES256', 'ML-DSA-44']):
            for c in cards:
                if isinstance(prov, Exception):
                    r = f'FAIL (PyJWKSet.from_dict) {type(prov).__name__}: {prov}'
                else:
                    card = json_format.ParseDict(json.loads((V / c).read_text()), AgentCard(), ignore_unknown_fields=False)
                    try:
                        create_signature_verifier(prov, algs)(card)
                        r = 'PASS'
                    except Exception as e:  # noqa: BLE001
                        r = f'FAIL {type(e).__name__}: {str(e)[:90]}'
                print(f'py | {jwks_name} | {mode} | algs={",".join(algs)} | {c} | {r}')
