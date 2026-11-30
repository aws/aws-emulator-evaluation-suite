"""register-client-authorization-code-without-scopes-rejected."""
from __future__ import annotations

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "register-client-authorization-code-without-scopes-rejected"
GROUP = "validation"
SERVICES = ["sso-oidc"]

AUTH_CODE = "authorization_code"
DEVICE_CODE = "urn:ietf:params:oauth:grant-type:device_code"
LOOPBACK = "http://127.0.0.1:8080/oauth/callback"
SCOPES_REQUIRED = ("InvalidScopeException", "Scopes are required for this grant")


def _refusal(call):
    """(code, message) of the refused call; a success raises with what it returned."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    answer.pop("clientSecret", None)
    raise AssertionError(f"RegisterClient accepted the request: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A public client asking for the authorization code grant must declare scopes: RegisterClient
    refuses absent and empty scopes with InvalidScopeException, while the device code grant alone
    needs none and its client reaches the CreateToken device code lookup."""
    oidc = ctx.client("sso-oidc")
    name = ctx.unique_name("sim2real-behav-oidc-noscope-")

    absent = _refusal(lambda: oidc.register_client(
        clientName=name, clientType="public", grantTypes=[AUTH_CODE], redirectUris=[LOOPBACK]))
    assert absent == SCOPES_REQUIRED, f"absent scopes answered {absent!r}"

    empty = _refusal(lambda: oidc.register_client(
        clientName=name, clientType="public", grantTypes=[AUTH_CODE], redirectUris=[LOOPBACK],
        scopes=[]))
    assert empty == SCOPES_REQUIRED, f"an empty scopes list answered {empty!r}"

    # Legal neighbour: the same registration without the authorization code grant.
    control = oidc.register_client(clientName=name, clientType="public", grantTypes=[DEVICE_CODE])
    assert len(control.get("clientId", "")) >= 16, (
        f"device code registration returned clientId {control.get('clientId')!r}"
    )
    assert control.get("clientSecretExpiresAt", 0) > control.get("clientIdIssuedAt", 0), (
        "secret expiry must follow issue time: "
        f"{control.get('clientIdIssuedAt')!r} -> {control.get('clientSecretExpiresAt')!r}"
    )

    try:
        oidc.create_token(
            clientId=control["clientId"], clientSecret=control["clientSecret"],
            grantType=DEVICE_CODE, deviceCode=ctx.unique_name("sim2real-unissued-code-"))
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError("CreateToken issued a token for a device code never started")
    assert got == ("InvalidGrantException", "Invalid device code provided"), (
        f"the control client did not reach the device code lookup: {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
