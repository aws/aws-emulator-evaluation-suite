"""create-token-scope-ignored-before-grant-lookup."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-token-scope-ignored-before-grant-lookup"
GROUP = "validation"
SERVICES = ["sso-oidc"]

_TOKEN_CHARS = re.compile(r"[A-Za-z0-9_\-.]+")
_DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
_NO_DEVICE_CODE = ("InvalidGrantException", "Invalid device code provided")
_NO_REFRESH_TOKEN = ("InvalidGrantException", "Invalid refresh token provided")


def _refused(call) -> tuple[str, str]:
    """(code, message) of a refused call; an accepted call raises, naming the keys it returned."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the token request was accepted, returning keys {sorted(answer)!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateToken never answers InvalidScopeException for its scope list: an undefined scope or an
    empty-string scope leaves the device code and refresh token grants at their own lookup refusal,
    InvalidGrantException with the same message as the identical request sent with no scope.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/OIDCAPIReference/API_CreateToken.html
    """
    oidc = ctx.client("sso-oidc")
    reg = oidc.register_client(
        clientName=ctx.unique_name("sim2real-behav-oidc-scope-"), clientType="public"
    )
    cid, secret = reg.get("clientId"), reg.get("clientSecret")
    assert isinstance(cid, str) and len(cid) >= 16 and _TOKEN_CHARS.fullmatch(cid), (
        f"RegisterClient returned a clientId of length {len(cid) if isinstance(cid, str) else 0}"
    )
    assert isinstance(secret, str) and len(secret) >= 32 and secret != cid, (
        f"RegisterClient returned a clientSecret of length "
        f"{len(secret) if isinstance(secret, str) else 0}"
    )
    creds = {"clientId": cid, "clientSecret": secret}
    device = {"grantType": _DEVICE_GRANT, "deviceCode": ctx.unique_name("sim2real-unissued-dc-")}
    refresh = {"grantType": "refresh_token", "refreshToken": ctx.unique_name("sim2real-unissued-rt-")}

    baseline_device = _refused(lambda: oidc.create_token(**creds, **device))
    assert baseline_device == _NO_DEVICE_CODE, (
        f"the device code request with no scope answered {baseline_device!r}"
    )
    baseline_refresh = _refused(lambda: oidc.create_token(**creds, **refresh))
    assert baseline_refresh == _NO_REFRESH_TOKEN, (
        f"the refresh token request with no scope answered {baseline_refresh!r}"
    )

    for scope in (["sim2real:scope-no-application-defines"], [""]):
        got_device = _refused(lambda s=scope: oidc.create_token(**creds, **device, scope=s))
        assert got_device == baseline_device, (
            f"the device code request with scope {scope!r} answered {got_device!r}, "
            f"not {baseline_device!r}"
        )
        got_refresh = _refused(lambda s=scope: oidc.create_token(**creds, **refresh, scope=s))
        assert got_refresh == baseline_refresh, (
            f"the refresh token request with scope {scope!r} answered {got_refresh!r}, "
            f"not {baseline_refresh!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
