"""updated-issuer-pool-tokens-name-the-issuer-host-that-serves-their-signing-key."""
from __future__ import annotations

import base64
import json
import ssl
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "updated-issuer-pool-tokens-name-the-issuer-host-that-serves-their-signing-key"
GROUP = "issuer-type"
SERVICES = ["cognito-idp"]

_SECRET = "Upd-Issuer-Pw-4410!"
_POOL_GONE = "ResourceNotFoundException"


def _undo(call, *gone: str):
    """Cleanup that runs ``call`` and raises unless the error says the resource is already gone."""

    def run_it() -> None:
        try:
            call()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone:
                raise

    return run_it


def _segment(jwt: str, index: int) -> dict:
    """One JSON segment (0 header, 1 claims) of a compact JWT, unverified."""
    parts = jwt.split(".")
    assert len(parts) == 3, f"token has {len(parts)} dot-separated segments, expected 3"
    raw = parts[index] + "=" * (-len(parts[index]) % 4)
    return json.loads(base64.urlsafe_b64decode(raw))


def _fetch(ctx, published: str) -> dict:
    """JSON body of an unsigned GET of a URL the pool published, dialed as published."""
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    url, headers = ctx.endpoint_route(published)
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers),  # noqa: S310
                                    timeout=30, context=tls) as answer:
            status, text = answer.status, answer.read().decode()
    except urllib.error.HTTPError as err:
        raise AssertionError(f"GET {published} answered HTTP {err.code}") from err
    except (urllib.error.URLError, TimeoutError, ConnectionError) as err:
        raise AssertionError(f"GET {published} reached no server: {err}") from err
    assert status == 200, f"GET {published} answered HTTP {status}"
    return json.loads(text)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A pool created with the UPDATED issuer type signs its tokens with an iss on the
    issuer-cognito-idp host, whose discovery document names that issuer and whose JWKS holds the
    key id the tokens carry.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_IssuerConfigurationType.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-tokens-verifying-a-jwt.html
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-updiss-"),
        IssuerConfiguration={"Type": "UPDATED"},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo(lambda p=pool: idp.delete_user_pool(UserPoolId=p), _POOL_GONE))

    app = idp.create_user_pool_client(
        UserPoolId=pool, ClientName=ctx.unique_name("sim2real-behav-updapp-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_undo(
        lambda p=pool, a=app: idp.delete_user_pool_client(UserPoolId=p, ClientId=a), _POOL_GONE))

    person = ctx.unique_name("sim2real-behav-upduser-")
    idp.admin_create_user(UserPoolId=pool, Username=person, MessageAction="SUPPRESS")
    ctx.on_cleanup(_undo(
        lambda p=pool, u=person: idp.admin_delete_user(UserPoolId=p, Username=u),
        _POOL_GONE, "UserNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool, Username=person, Password=_SECRET, Permanent=True)

    issued = idp.admin_initiate_auth(
        UserPoolId=pool, ClientId=app, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": person, "PASSWORD": _SECRET},
    )["AuthenticationResult"]
    want_iss = ctx.service_url(f"https://issuer-cognito-idp.{ctx.region}.amazonaws.com") + f"/{pool}"
    id_iss = _segment(issued["IdToken"], 1).get("iss")
    access_iss = _segment(issued["AccessToken"], 1).get("iss")
    assert id_iss == want_iss, f"ID token iss was {id_iss!r}, expected {want_iss!r}"
    assert access_iss == want_iss, f"access token iss was {access_iss!r}, expected {want_iss!r}"

    discovery = _fetch(ctx, f"{id_iss}/.well-known/openid-configuration")
    assert discovery.get("issuer") == id_iss, (
        f"discovery issuer was {discovery.get('issuer')!r}, expected the token iss {id_iss!r}"
    )
    jwks_uri = discovery.get("jwks_uri")
    assert jwks_uri == f"{id_iss}/.well-known/jwks.json", f"discovery jwks_uri was {jwks_uri!r}"

    kids = {k.get("kid") for k in _fetch(ctx, jwks_uri).get("keys", [])}
    for label, jwt in (("ID", issued["IdToken"]), ("access", issued["AccessToken"])):
        kid = _segment(jwt, 0).get("kid")
        assert kid in kids, f"{label} token kid {kid!r} is not among the {len(kids)} JWKS key ids"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
