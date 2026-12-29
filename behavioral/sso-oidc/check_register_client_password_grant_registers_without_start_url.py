"""register-client-password-grant-registers-without-start-url."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-client-password-grant-registers-without-start-url"
GROUP = "validation"
SERVICES = ["sso-oidc"]

_TOKEN_CHARS = re.compile(r"[A-Za-z0-9_\-.]+")
_SCOPES = ["sso:account:access"]
_LOOPBACK = ["http://127.0.0.1:8765/oauth/callback"]


def _refused(call) -> tuple[str, str]:
    """(code, message) of a refused call; an accepted call raises, naming the keys it returned."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, returning keys {sorted(answer)!r}")


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RegisterClient registers a password-grant client carrying scopes and a redirect URI with no
    issuerUrl, never UnsupportedGrantTypeException, while the same request for authorization_code is
    InvalidRequestException "Start URL is required"; CreateToken refuses the password grant itself.
    """
    oidc = ctx.client("sso-oidc")
    fields = {"clientType": "public", "scopes": _SCOPES, "redirectUris": _LOOPBACK}

    auth_code = _refused(lambda: oidc.register_client(
        clientName=ctx.unique_name("sim2real-behav-oidc-ac-"),
        grantTypes=["authorization_code"], **fields))
    assert auth_code == ("InvalidRequestException", "Start URL is required"), (
        f"the authorization_code registration without issuerUrl answered {auth_code!r}"
    )

    reg = oidc.register_client(
        clientName=ctx.unique_name("sim2real-behav-oidc-pw-"), grantTypes=["password"], **fields)
    cid, secret = reg.get("clientId"), reg.get("clientSecret")
    assert isinstance(cid, str) and len(cid) >= 16 and _TOKEN_CHARS.fullmatch(cid), (
        f"the password registration returned a clientId of length {len(cid) if isinstance(cid, str) else 0}"
    )
    assert isinstance(secret, str) and len(secret) >= 32 and secret != cid, (
        f"the password registration returned a clientSecret of length "
        f"{len(secret) if isinstance(secret, str) else 0}"
    )
    assert reg["clientSecretExpiresAt"] > reg["clientIdIssuedAt"], (
        f"the secret expires at {reg['clientSecretExpiresAt']!r}, not after {reg['clientIdIssuedAt']!r}"
    )

    lookup = _refused(lambda: oidc.create_token(
        clientId=cid, clientSecret=secret, grantType="refresh_token",
        refreshToken=ctx.unique_name("sim2real-unissued-rt-")))
    assert lookup == ("InvalidGrantException", "Invalid refresh token provided"), (
        f"the password client's refresh_token request answered {lookup!r}"
    )
    password = _refused(lambda: oidc.create_token(
        clientId=cid, clientSecret=secret, grantType="password"))
    assert password == ("InvalidRequestException", "Invalid request"), (
        f"the password grant of the client registered for it answered {password!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
