"""register-client-accepts-grant-types-token-endpoint-refuses."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-client-accepts-grant-types-token-endpoint-refuses"
GROUP = "validation"
SERVICES = ["sso-oidc"]

_CLIENT_ID_SHAPE = re.compile(r"[A-Za-z0-9_-]{16,256}")
_SECRET_SHAPE = re.compile(r"\S{32,8192}")

_DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
_UNDEFINED_GRANT = "sim2real-grant-type-not-defined-by-oauth"
_REFUSED_GRANT = ("InvalidRequestException", "Invalid request")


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """RegisterClient accepts password, client_credentials and an undefined grant type, yet CreateToken
    refuses each for the client registered with it as InvalidRequestException "Invalid request", while
    the device code grant listed beside them reaches device code lookup.
    """
    oidc = ctx.client("sso-oidc")

    mixed = oidc.register_client(
        clientName=ctx.unique_name("sim2real-behav-ssooidc-gt-"),
        clientType="public",
        grantTypes=["password", "client_credentials", _DEVICE_GRANT],
    )
    undefined = oidc.register_client(
        clientName=ctx.unique_name("sim2real-behav-ssooidc-gt-"),
        clientType="public",
        grantTypes=[_UNDEFINED_GRANT],
    )
    for label, reg in (("mixed", mixed), ("undefined", undefined)):
        _assert_credentials(f"the {label} grant type", reg)
        assert reg["clientSecretExpiresAt"] > reg["clientIdIssuedAt"], (
            f"{label} client secret expires at {reg['clientSecretExpiresAt']!r}, "
            f"not after its issue time {reg['clientIdIssuedAt']!r}"
        )
    assert mixed["clientId"] != undefined["clientId"], "two registrations returned one clientId"

    refused = (
        ("password", mixed),
        ("client_credentials", mixed),
        (_UNDEFINED_GRANT, undefined),
    )
    for grant, reg in refused:
        got = _refusal(
            lambda g=grant, r=reg: oidc.create_token(
                clientId=r["clientId"],
                clientSecret=r["clientSecret"],
                grantType=g,
            )
        )
        assert got == _REFUSED_GRANT, (
            f"a {grant!r} grant for a client registered with it answered {got!r}"
        )

    device = _refusal(
        lambda: oidc.create_token(
            clientId=mixed["clientId"],
            clientSecret=mixed["clientSecret"],
            grantType=_DEVICE_GRANT,
            deviceCode=ctx.unique_name("sim2real-unissued-device-code-"),
        )
    )
    assert device == ("InvalidGrantException", "Invalid device code provided"), (
        f"the device code grant of the same client answered {device!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
