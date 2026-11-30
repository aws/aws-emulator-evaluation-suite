"""register-client-authorization-code-requires-scopes-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-client-authorization-code-requires-scopes-rejected"
GROUP = "validation"
SERVICES = ["sso-oidc"]

_CLIENT_ID_SHAPE = re.compile(r"[A-Za-z0-9_-]{16,256}")
_SECRET_SHAPE = re.compile(r"\S{32,8192}")

_DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
_LOOPBACK_REDIRECT = "http://127.0.0.1:8400/callback"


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
    """RegisterClient refuses an authorization_code client with no scopes, or an empty scope list,
    with InvalidScopeException "Scopes are required for this grant"; the same request for the device
    code grant registers a client whose credentials reach CreateToken's device code lookup.
    """
    oidc = ctx.client("sso-oidc")

    for scopes in (None, []):
        request = {
            "clientName": ctx.unique_name("sim2real-behav-ssooidc-ac-"),
            "clientType": "public",
            "grantTypes": ["authorization_code"],
            "redirectUris": [_LOOPBACK_REDIRECT],
        }
        if scopes is not None:
            request["scopes"] = scopes
        got = _refusal(lambda req=request: oidc.register_client(**req))
        assert got == ("InvalidScopeException", "Scopes are required for this grant"), (
            f"authorization_code registration with scopes={scopes!r} answered {got!r}"
        )

    control = oidc.register_client(
        clientName=ctx.unique_name("sim2real-behav-ssooidc-dc-"),
        clientType="public",
        grantTypes=[_DEVICE_GRANT],
        redirectUris=[_LOOPBACK_REDIRECT],
    )
    _assert_credentials("the device code", control)
    lookup = _refusal(
        lambda: oidc.create_token(
            clientId=control["clientId"],
            clientSecret=control["clientSecret"],
            grantType=_DEVICE_GRANT,
            deviceCode=ctx.unique_name("sim2real-unissued-device-code-"),
        )
    )
    assert lookup == ("InvalidGrantException", "Invalid device code provided"), (
        f"the registered control client's token request answered {lookup!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
