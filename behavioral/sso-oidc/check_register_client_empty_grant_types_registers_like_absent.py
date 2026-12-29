"""register-client-empty-grant-types-registers-like-absent."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-client-empty-grant-types-registers-like-absent"
GROUP = "representation"
SERVICES = ["sso-oidc"]

_DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
_TOKEN_CHARS = re.compile(r"[A-Za-z0-9_\-.]+")


def _refused(call) -> tuple[str, str]:
    """(code, message) of a refused call; an accepted call raises, naming the keys it returned."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the token request was accepted, returning keys {sorted(answer)!r}")


def _lookups(oidc, ctx, reg) -> tuple[tuple[str, str], tuple[str, str]]:
    """The device code and refresh token refusals CreateToken gives this client for unissued values."""
    creds = {"clientId": reg["clientId"], "clientSecret": reg["clientSecret"]}
    device = _refused(lambda: oidc.create_token(
        **creds, grantType=_DEVICE_GRANT, deviceCode=ctx.unique_name("sim2real-unissued-dc-")))
    refresh = _refused(lambda: oidc.create_token(
        **creds, grantType="refresh_token", refreshToken=ctx.unique_name("sim2real-unissued-rt-")))
    return device, refresh


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """RegisterClient with an empty grantTypes list registers a client with fresh credentials, as a
    request with no grantTypes member does, and CreateToken refuses an unissued device code and refresh
    token for either client with the same InvalidGrantException messages.
    """
    oidc = ctx.client("sso-oidc")
    empty = oidc.register_client(
        clientName=ctx.unique_name("sim2real-behav-oidc-nogrants-"), clientType="public", grantTypes=[]
    )
    absent = oidc.register_client(
        clientName=ctx.unique_name("sim2real-behav-oidc-default-"), clientType="public"
    )
    for label, reg in (("empty grantTypes", empty), ("absent grantTypes", absent)):
        cid, secret = reg.get("clientId"), reg.get("clientSecret")
        assert isinstance(cid, str) and len(cid) >= 16 and _TOKEN_CHARS.fullmatch(cid), (
            f"the {label} registration returned a clientId of length "
            f"{len(cid) if isinstance(cid, str) else 0}"
        )
        assert isinstance(secret, str) and len(secret) >= 32 and secret != cid, (
            f"the {label} registration returned a clientSecret of length "
            f"{len(secret) if isinstance(secret, str) else 0}"
        )
        assert reg["clientSecretExpiresAt"] > reg["clientIdIssuedAt"], (
            f"the {label} secret expires at {reg['clientSecretExpiresAt']!r}, "
            f"not after issue time {reg['clientIdIssuedAt']!r}"
        )
    assert empty["clientId"] != absent["clientId"], "two registrations returned one clientId"

    for label, reg in (("absent grantTypes", absent), ("empty grantTypes", empty)):
        device, refresh = _lookups(oidc, ctx, reg)
        assert device == ("InvalidGrantException", "Invalid device code provided"), (
            f"the {label} client's device code request answered {device!r}"
        )
        assert refresh == ("InvalidGrantException", "Invalid refresh token provided"), (
            f"the {label} client's refresh token request answered {refresh!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
