"""create-token-authorization-code-grant-refused-for-default-client."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-token-authorization-code-grant-refused-for-default-client"
GROUP = "validation"
SERVICES = ["sso-oidc"]

DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
CALLBACK = "https://example.com/callback"
# RFC 7636 code verifiers are 43 to 128 characters.
VERIFIER = "pkce-verifier-" + "v" * 40
# A client secret is a JWS in compact form: three base64url segments, the header opening '{"'.
SECRET_FORM = r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"


def _refused(call) -> tuple[str, str]:
    """Code and message of the refusal; an accepted request fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"CreateToken issued a token instead of refusing: keys {sorted(answer)!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An authorization_code grant with a code, redirect URI and PKCE verifier is InvalidRequestException
    "Invalid request" for any client: a client registered without grantTypes, with its own secret or a
    malformed one, and a client id never registered. The same credentials reach device code lookup."""
    oidc = ctx.client("sso-oidc")
    reg = oidc.register_client(clientName=ctx.unique_name("sim2real-behav-oidc-authcode-"),
                               clientType="public")
    client_id, secret = reg["clientId"], reg["clientSecret"]
    assert isinstance(client_id, str) and re.fullmatch(r"[A-Za-z0-9_-]{16,64}", client_id), (
        f"registration returned a clientId of length {len(client_id)}, not 16 to 64 URL-safe characters"
    )
    assert isinstance(secret, str) and re.fullmatch(SECRET_FORM, secret), (
        f"registration returned a clientSecret of length {len(secret)} that is not a compact JWS"
    )
    unissued = ctx.unique_name("sim2real-unissued-code-")

    lookup = _refused(lambda: oidc.create_token(
        clientId=client_id, clientSecret=secret, grantType=DEVICE_GRANT, deviceCode=unissued))
    assert lookup == ("InvalidGrantException", "Invalid device code provided"), (
        f"the device code grant from the same credentials answered {lookup!r}"
    )

    unregistered = ctx.unique_name("sim2real-unregistered-client-")
    for label, cid, candidate in (("its own secret", client_id, secret),
                                  ("a malformed secret", client_id, "sim2real-malformed-client-secret"),
                                  ("a client id never registered", unregistered, "sim2real-unregistered-secret")):
        got = _refused(lambda c=cid, s=candidate: oidc.create_token(
            clientId=c, clientSecret=s, grantType="authorization_code", code=unissued,
            redirectUri=CALLBACK, codeVerifier=VERIFIER))
        assert got == ("InvalidRequestException", "Invalid request"), (
            f"an authorization_code grant with {label} answered {got!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
