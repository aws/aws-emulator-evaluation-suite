"""create-token-grant-lookup-precedes-empty-client-credentials."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-token-grant-lookup-precedes-empty-client-credentials"
GROUP = "validation"
SERVICES = ["sso-oidc"]

_CLIENT_ID = re.compile(r"[A-Za-z0-9_-]{16,128}")
_CLIENT_SECRET = re.compile(r"[A-Za-z0-9._-]{32,4096}")
_DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"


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
    """CreateToken looks up an unissued device code or refresh token before it checks the client: an
    empty clientId or an empty clientSecret gets the same InvalidGrantException as the registered
    pair, never a refusal of the client itself.
    """
    oidc = ctx.client("sso-oidc")
    reg = oidc.register_client(clientName=ctx.unique_name("sim2real-oidc-empty-"), clientType="public")
    client_id, secret = _credentials(reg)
    pairs = (
        ("the registered pair", client_id, secret),
        ("an empty clientId", "", secret),
        ("an empty clientSecret", client_id, ""),
    )
    grants = (
        (_DEVICE_GRANT, "deviceCode", "Invalid device code provided"),
        ("refresh_token", "refreshToken", "Invalid refresh token provided"),
    )

    for grant, member, message in grants:
        for label, client_id, secret in pairs:
            got = _answer(
                lambda g=grant, m=member, c=client_id, s=secret: oidc.create_token(
                    clientId=c,
                    clientSecret=s,
                    grantType=g,
                    **{m: ctx.unique_name("sim2real-oidc-unissued-")},
                )
            )
            assert got == ("InvalidGrantException", message), (
                f"{grant!r} with {label} answered {got!r}, expected InvalidGrantException {message!r}"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
