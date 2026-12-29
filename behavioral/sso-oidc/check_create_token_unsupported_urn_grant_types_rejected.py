"""create-token-unsupported-urn-grant-types-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-token-unsupported-urn-grant-types-rejected"
GROUP = "validation"
SERVICES = ["sso-oidc"]

_CLIENT_ID = re.compile(r"[A-Za-z0-9_-]{16,128}")
_CLIENT_SECRET = re.compile(r"[A-Za-z0-9._-]{32,4096}")
_DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
_GRANT_REFUSED = ("InvalidRequestException", "Invalid request")
_OFF_LIST = (
    "urn:ietf:params:oauth:grant-type:jwt-bearer",
    "urn:ietf:params:oauth:grant-type:token-exchange",
    _DEVICE_GRANT + "x",
    "REFRESH_TOKEN",
)


def _answer(call) -> tuple[str, str]:
    """The (code, message) a refused ``call`` returns; a call that succeeds fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned keys {sorted(got)!r}")


def _credentials(reg: dict) -> tuple[str, str]:
    """The clientId and clientSecret a registration issues, each an opaque URL-safe token of its own."""
    client_id, secret = reg.get("clientId"), reg.get("clientSecret")
    assert isinstance(client_id, str) and _CLIENT_ID.fullmatch(client_id), (
        f"clientId is not a URL-safe token of 16 to 128 characters: {type(client_id).__name__} "
        f"of length {len(client_id) if isinstance(client_id, str) else None}"
    )
    assert isinstance(secret, str) and _CLIENT_SECRET.fullmatch(secret), (
        f"clientSecret is not a URL-safe token of 32 to 4096 characters: {type(secret).__name__} "
        f"of length {len(secret) if isinstance(secret, str) else None}"
    )
    assert secret != client_id, "clientSecret equals clientId"
    return client_id, secret


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateToken matches grantType exactly: the JWT bearer and token exchange
    URNs, a suffixed device code URN and an upper-case refresh_token are InvalidRequestException
    "Invalid request", while refresh_token and the device code URN reach their grant lookups.
    """
    oidc = ctx.client("sso-oidc")
    reg = oidc.register_client(clientName=ctx.unique_name("sim2real-oidc-grant-"), clientType="public")
    client_id, secret = _credentials(reg)

    def token(grant: str, **grant_input):
        return lambda: oidc.create_token(
            clientId=client_id, clientSecret=secret, grantType=grant, **grant_input
        )

    refresh = _answer(token("refresh_token", refreshToken=ctx.unique_name("sim2real-oidc-unissued-")))
    assert refresh == ("InvalidGrantException", "Invalid refresh token provided"), (
        f"refresh_token with an unissued token answered {refresh!r}"
    )
    device = _answer(token(_DEVICE_GRANT, deviceCode=ctx.unique_name("sim2real-oidc-unissued-")))
    assert device == ("InvalidGrantException", "Invalid device code provided"), (
        f"the device code grant with an unissued code answered {device!r}"
    )

    for grant in _OFF_LIST:
        got = _answer(
            token(
                grant,
                refreshToken=ctx.unique_name("sim2real-oidc-unissued-"),
                deviceCode=ctx.unique_name("sim2real-oidc-unissued-"),
            )
        )
        assert got == _GRANT_REFUSED, f"grantType {grant!r} answered {got!r}, expected {_GRANT_REFUSED!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
