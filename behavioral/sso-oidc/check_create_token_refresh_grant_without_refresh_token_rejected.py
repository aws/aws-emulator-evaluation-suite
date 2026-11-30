"""create-token-refresh-grant-without-refresh-token-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-token-refresh-grant-without-refresh-token-rejected"
GROUP = "validation"
SERVICES = ["sso-oidc"]

_CLIENT_ID_SHAPE = re.compile(r"[A-Za-z0-9_-]{16,256}")
_SECRET_SHAPE = re.compile(r"\S{32,8192}")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")

def _assert_credentials(label: str, reg: dict) -> None:
    """A registration's clientId and clientSecret are distinct, whitespace-free strings of usable length."""
    client_id, secret = reg.get("clientId"), reg.get("clientSecret")
    assert isinstance(client_id, str) and _CLIENT_ID_SHAPE.fullmatch(client_id), (
        f"{label} registration returned a clientId of type {type(client_id).__name__}, "
        f"length {len(client_id) if isinstance(client_id, str) else 0}"
    )
    assert isinstance(secret, str) and _SECRET_SHAPE.fullmatch(secret), (
        f"{label} registration returned a clientSecret of type {type(secret).__name__}, "
        f"length {len(secret) if isinstance(secret, str) else 0}"
    )
    assert secret != client_id, f"{label} registration returned its clientId as its clientSecret"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateToken with grantType refresh_token and no refreshToken is InvalidRequestException "Refresh
    token is required"; the same request carrying an unissued refresh token reaches token lookup and is
    InvalidGrantException "Invalid refresh token provided".
    """
    oidc = ctx.client("sso-oidc")
    client = oidc.register_client(
        clientName=ctx.unique_name("sim2real-behav-ssooidc-rt-"),
        clientType="public",
        grantTypes=["refresh_token"],
    )
    _assert_credentials("the refresh_token", client)

    missing = _refusal(
        lambda: oidc.create_token(
            clientId=client["clientId"],
            clientSecret=client["clientSecret"],
            grantType="refresh_token",
        )
    )
    assert missing == ("InvalidRequestException", "Refresh token is required"), (
        f"a refresh_token grant with no refreshToken answered {missing!r}"
    )

    unissued = _refusal(
        lambda: oidc.create_token(
            clientId=client["clientId"],
            clientSecret=client["clientSecret"],
            grantType="refresh_token",
            refreshToken=ctx.unique_name("sim2real-unissued-refresh-token-"),
        )
    )
    assert unissued == ("InvalidGrantException", "Invalid refresh token provided"), (
        f"a refresh_token grant with an unissued refreshToken answered {unissued!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
