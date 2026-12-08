"""openid-discovery-and-jwks-answer-a-browser-origin-with-cors."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import ssl
import urllib.error
import urllib.request
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "openid-discovery-and-jwks-answer-a-browser-origin-with-cors"
GROUP = "oidc-discovery"
SERVICES = ["cognito-idp"]

# The origin a browser-based relying party would fetch the provider metadata from.
ORIGIN = "https://spa.example.com"

# DER DigestInfo header that precedes a SHA-256 digest in an RSASSA-PKCS1-v1_5 signature block.
SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A browser fetching the pool's openid-configuration with an Origin gets JSON naming the
    tokens' issuer with Access-Control-Allow-Origin '*', and so does the jwks_uri it names, whose
    keys include the one that signed the pool's ID token.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/federation-endpoints.html"""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-oidccors-pool-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(_release(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                            "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        f"the pool id ({len(pool_id)} chars) does not read <region>_<alphanumerics>"
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-oidccors-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[\w+]{1,128}", client_id), (
        f"the client id ({len(client_id)} chars) is not a word-character string"
    )

    user = ctx.unique_name("sim2real-oidccors-user-")
    password = f"Pw-{uuid.uuid4().hex}-cC3!"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    ctx.on_cleanup(_release(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=user),
                            "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=password,
                                Permanent=True)
    id_token = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": password},
    )["AuthenticationResult"]["IdToken"]
    header, claims = _segment(id_token, 0), _segment(id_token, 1)
    iss = claims.get("iss")
    assert isinstance(iss, str) and iss.startswith("https://") and iss.endswith(f"/{pool_id}"), (
        f"the ID token's iss does not end in the pool id (ends {str(iss)[-12:]!r})"
    )
    assert header.get("alg") == "RS256" and isinstance(header.get("kid"), str), (
        f"the ID token header has alg {header.get('alg')!r} and members {sorted(header)!r}"
    )

    tls = _tls(ctx.http_verify)
    status, media, allow, doc = _fetch(tls, ctx.endpoint_url(f"{iss}/.well-known/openid-configuration"))
    seen = (status, media, allow, doc.get("issuer") == iss)
    assert seen == (200, "application/json", "*", True), (
        f"the discovery document answered (status, media type, allowed origin, issuer matches) "
        f"{seen!r}"
    )
    jwks_uri = doc.get("jwks_uri")
    assert isinstance(jwks_uri, str), f"the discovery document has members {sorted(doc)!r}"

    status, media, allow, keys = _fetch(tls, ctx.endpoint_url(jwks_uri))
    assert isinstance(keys.get("keys"), list), f"the key set has members {sorted(keys)!r}"
    kids = [k.get("kid") for k in keys["keys"]]
    seen = (status, media, allow, kids.count(header["kid"]))
    assert seen == (200, "application/json", "*", 1), (
        f"the jwks_uri answered (status, media type, allowed origin, keys with the token's kid) "
        f"{seen!r} over {len(kids)} key(s)"
    )
    jwk = next(k for k in keys["keys"] if k.get("kid") == header["kid"])
    assert (jwk.get("kty"), isinstance(jwk.get("n"), str), isinstance(jwk.get("e"), str)) == (
        "RSA", True, True
    ), f"the token's key has kty {jwk.get('kty')!r} and members {sorted(jwk)!r}"
    assert _rs256_verifies(id_token, jwk), (
        "the ID token's RS256 signature does not verify under the published key with its kid"
    )


def _fetch(tls: ssl.SSLContext, url: str) -> tuple[int, str, str | None, dict]:
    """GET with a browser Origin: (status, media type, Access-Control-Allow-Origin, JSON body)."""
    req = urllib.request.Request(url, headers={"Origin": ORIGIN})
    try:
        with urllib.request.urlopen(req, timeout=30, context=tls) as resp:
            status, headers, raw = resp.status, resp.headers, resp.read()
    except urllib.error.HTTPError as err:
        status, headers, raw = err.code, err.headers, err.read()
    try:
        body = json.loads(raw.decode() or "{}")
    except ValueError:
        body = {"non_json": raw[:120].decode(errors="replace")}
    media = (headers.get("Content-Type") or "").split(";")[0].strip()
    return status, media, headers.get("Access-Control-Allow-Origin"), body


def _tls(verify) -> ssl.SSLContext:
    """The SSL context ``ctx.http_verify`` names: unverified, a CA bundle path, or the default."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _unb64(text: str) -> bytes:
    """Bytes of an unpadded base64url string."""
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _segment(jwt: str, index: int) -> dict:
    """One decoded JSON segment (0 header, 1 claims) of a compact JWS, unverified."""
    parts = jwt.split(".")
    assert len(parts) == 3, f"the ID token had {len(parts)} segments, expected 3"
    return json.loads(_unb64(parts[index]))


def _rs256_verifies(jwt: str, jwk: dict) -> bool:
    """Whether the compact JWS's signature is RSASSA-PKCS1-v1_5 SHA-256 under the JWK's (n, e)."""
    head, body, sig = jwt.split(".")
    n = int.from_bytes(_unb64(jwk["n"]), "big")
    e = int.from_bytes(_unb64(jwk["e"]), "big")
    width = (n.bit_length() + 7) // 8
    signature = int.from_bytes(_unb64(sig), "big")
    if signature >= n:
        return False
    block = pow(signature, e, n).to_bytes(width, "big")
    digest = hashlib.sha256(f"{head}.{body}".encode()).digest()
    fill = width - 3 - len(SHA256_DIGEST_INFO) - len(digest)
    return block == b"\x00\x01" + b"\xff" * fill + b"\x00" + SHA256_DIGEST_INFO + digest


def _release(delete, *gone: str):
    """A cleanup calling ``delete``; only the codes in ``gone`` count as already deleted."""

    def call() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
