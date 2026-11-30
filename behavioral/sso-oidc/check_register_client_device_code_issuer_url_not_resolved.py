"""register-client-device-code-issuer-url-not-resolved."""
from __future__ import annotations

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "register-client-device-code-issuer-url-not-resolved"
GROUP = "validation"
SERVICES = ["sso-oidc"]

DEVICE_CODE = "urn:ietf:params:oauth:grant-type:device_code"
SCOPES = ["sso:account:access"]
ABSENT_INSTANCE_ISSUER = "https://identitycenter.amazonaws.com/ssoins-0000000000000000"


def _error(call):
    """(code, message) of the refused call; a success raises with what it returned."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    answer.pop("clientSecret", None)
    answer.pop("accessToken", None)
    raise AssertionError(f"the call was accepted: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RegisterClient resolves issuerUrl only for the authorization code grant: a device code client
    naming an absent instance is registered and reaches CreateToken's device code lookup, while
    the same issuer on an authorization code client is refused with AccessDeniedException.
    """
    oidc = ctx.client("sso-oidc")
    name = ctx.unique_name("sim2real-behav-oidc-dcissuer-")

    client = oidc.register_client(
        clientName=name, clientType="public", grantTypes=[DEVICE_CODE], scopes=SCOPES,
        issuerUrl=ABSENT_INSTANCE_ISSUER)
    assert len(client.get("clientId", "")) >= 16, (
        f"device code registration naming an issuer returned clientId {client.get('clientId')!r}"
    )
    assert len(client.get("clientSecret", "")) >= 16, "the registration returned no clientSecret"

    lookup = _error(lambda: oidc.create_token(
        clientId=client["clientId"], clientSecret=client["clientSecret"], grantType=DEVICE_CODE,
        deviceCode=ctx.unique_name("sim2real-unissued-code-")))
    assert lookup == ("InvalidGrantException", "Invalid device code provided"), (
        f"the registered client did not reach the device code lookup: {lookup!r}"
    )

    contrast = _error(lambda: oidc.register_client(
        clientName=name, clientType="public", grantTypes=["authorization_code"],
        redirectUris=["http://127.0.0.1:8080/oauth/callback"], scopes=SCOPES,
        issuerUrl=ABSENT_INSTANCE_ISSUER))
    assert contrast == (
        "AccessDeniedException",
        "Request refers to an Identity Center instance that does not exist or does not exist in "
        "this region.",
    ), f"the authorization code registration answered {contrast!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
