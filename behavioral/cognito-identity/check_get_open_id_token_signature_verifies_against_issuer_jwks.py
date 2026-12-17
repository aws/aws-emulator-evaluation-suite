"""get-open-id-token-signature-verifies-against-issuer-jwks."""
from __future__ import annotations

import base64
import hashlib
import json
import ssl
import urllib.request

from behavioral_harness import tags

CHECK = "get-open-id-token-signature-verifies-against-issuer-jwks"
GROUP = "openid-token"
SERVICES = ["cognito-identity"]

# DER prefix of a SHA-512 DigestInfo, the payload an RS512 PKCS#1 v1.5 signature wraps.
_SHA512_DIGEST_INFO = bytes.fromhex("3051300d060960864801650304020305000440")


def _b64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _segments(token: str):
    """``(header, claims, signing_input, signature)`` of a compact JWS."""
    head, body, sig = token.split(".")
    return (
        json.loads(_b64url(head)),
        json.loads(_b64url(body)),
        f"{head}.{body}".encode(),
        _b64url(sig),
    )


def _rs512_holds(jwk: dict, signing_input: bytes, signature: bytes) -> bool:
    """Whether ``signature`` is a valid RS512 signature of ``signing_input`` under ``jwk``."""
    n = int.from_bytes(_b64url(jwk["n"]), "big")
    e = int.from_bytes(_b64url(jwk["e"]), "big")
    size = (n.bit_length() + 7) // 8
    if len(signature) != size:
        return False
    em = pow(int.from_bytes(signature, "big"), e, n).to_bytes(size, "big")
    digest = _SHA512_DIGEST_INFO + hashlib.sha512(signing_input).digest()
    expected = b"\x00\x01" + b"\xff" * (size - len(digest) - 3) + b"\x00" + digest
    return em == expected


def _get_json(ctx, url: str) -> dict:
    cafile = ctx.http_verify if isinstance(ctx.http_verify, str) else None
    tls = ssl.create_default_context(cafile=cafile)
    with urllib.request.urlopen(url, timeout=30, context=tls) as resp:  # noqa: S310 - helper URL
        assert resp.status == 200, f"GET of the issuer's document answered HTTP {resp.status}"
        return json.loads(resp.read())


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:representation",
    "plane:data",
    "dp:endpoint",
)
def run(ctx) -> None:
    """GetOpenIdToken returns an RS512 token the pool issues for the identity, whose signature
    verifies against the key its issuer's discovery document publishes; a changed claim does not.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    ci = ctx.client("cognito-identity")
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_oidjwks_"),
        AllowUnauthenticatedIdentities=True,
        AllowClassicFlow=True,
        IdentityPoolTags={"sim2real": GROUP},
    )["IdentityPoolId"]
    ctx.on_cleanup(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id))

    identity_id = ci.get_id(IdentityPoolId=pool_id)["IdentityId"]
    first = ci.get_open_id_token(IdentityId=identity_id)
    assert first["IdentityId"] == identity_id, (
        "GetOpenIdToken answered for another identity than the one it was asked about"
    )

    header, claims, signing_input, signature = _segments(first["Token"])
    assert header.get("alg") == "RS512" and header.get("kid"), (
        f"token header alg={header.get('alg')!r} kid present={bool(header.get('kid'))}"
    )
    assert claims.get("aud") == pool_id and claims.get("sub") == identity_id, (
        f"aud matches pool={claims.get('aud') == pool_id}, "
        f"sub matches identity={claims.get('sub') == identity_id}"
    )
    assert "unauthenticated" in claims.get("amr", []), f"amr claim was {claims.get('amr')!r}"
    issuer = claims["iss"]
    assert issuer.startswith("https://"), f"iss claim has scheme {issuer.split(':', 1)[0]!r}"

    discovery = _get_json(ctx, ctx.endpoint_url(issuer) + "/.well-known/openid-configuration")
    assert discovery.get("issuer") == issuer, (
        "the issuer's discovery document names a different issuer than the token's iss claim"
    )
    jwks = _get_json(ctx, ctx.endpoint_url(discovery["jwks_uri"]))
    key = next((k for k in jwks.get("keys", []) if k.get("kid") == header["kid"]), None)
    assert key is not None, (
        f"the token's kid is not among the {len(jwks.get('keys', []))} published keys"
    )
    assert (key.get("kty"), key.get("alg", header["alg"])) == ("RSA", header["alg"]), (
        f"published key type {key.get('kty')!r} alg {key.get('alg')!r} for a {header['alg']} token"
    )
    assert _rs512_holds(key, signing_input, signature), (
        "the token's signature does not verify against the issuer's published key"
    )

    head, body, _ = first["Token"].split(".")
    altered = dict(claims, sub=f"{ctx.region}:00000000-0000-0000-0000-000000000000")
    altered_body = base64.urlsafe_b64encode(json.dumps(altered).encode()).rstrip(b"=")
    assert not _rs512_holds(key, f"{head}.".encode() + altered_body, signature), (
        "the signature also verified over a token whose sub claim was changed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
