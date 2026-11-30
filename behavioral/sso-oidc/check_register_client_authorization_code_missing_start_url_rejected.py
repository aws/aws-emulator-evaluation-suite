"""register-client-authorization-code-missing-start-url-rejected."""
from __future__ import annotations

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "register-client-authorization-code-missing-start-url-rejected"
GROUP = "validation"
SERVICES = ["sso-oidc"]

DEVICE_CODE = "urn:ietf:params:oauth:grant-type:device_code"
SCOPES = ["sso:account:access"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An authorization code client with scopes but no issuerUrl is refused with
    InvalidRequestException "Start URL is required"; the same scopes on a device code client need
    no issuer, and that client reaches the CreateToken device code lookup.
    """
    oidc = ctx.client("sso-oidc")
    name = ctx.unique_name("sim2real-behav-oidc-nostart-")

    try:
        answer = oidc.register_client(
            clientName=name, clientType="public", grantTypes=["authorization_code"],
            redirectUris=["http://127.0.0.1:8080/oauth/callback"], scopes=SCOPES)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        answer.pop("clientSecret", None)
        raise AssertionError(f"RegisterClient accepted a client with no issuer: {answer!r}")
    assert got == ("InvalidRequestException", "Start URL is required"), (
        f"no issuerUrl answered {got!r}"
    )

    control = oidc.register_client(
        clientName=name, clientType="public", grantTypes=[DEVICE_CODE], scopes=SCOPES)
    assert len(control.get("clientId", "")) >= 16, (
        f"device code registration with scopes returned clientId {control.get('clientId')!r}"
    )
    try:
        oidc.create_token(
            clientId=control["clientId"], clientSecret=control["clientSecret"],
            grantType=DEVICE_CODE, deviceCode=ctx.unique_name("sim2real-unissued-code-"))
    except ClientError as exc:
        lookup = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError("CreateToken issued a token for a device code never started")
    assert lookup == ("InvalidGrantException", "Invalid device code provided"), (
        f"the scoped device code client did not reach the device code lookup: {lookup!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
