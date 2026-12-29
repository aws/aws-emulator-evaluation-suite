"""register-client-blank-client-name-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-client-blank-client-name-rejected"
GROUP = "validation"
SERVICES = ["sso-oidc"]

_CLIENT_ID = re.compile(r"[A-Za-z0-9_-]{16,128}")
_CLIENT_SECRET = re.compile(r"[A-Za-z0-9._-]{32,4096}")
_DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
_NAME_REFUSED = ("InvalidClientMetadataException", "Invalid client name provided")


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
    """RegisterClient refuses an empty and a whitespace-only clientName as InvalidClientMetadataException
    "Invalid client name provided", while the same public registration under a real name returns a
    credential pair that CreateToken authenticates far enough to look up the device code.
    """
    oidc = ctx.client("sso-oidc")

    for label, name in (("an empty", ""), ("a whitespace-only", "   ")):
        got = _answer(lambda n=name: oidc.register_client(clientName=n, clientType="public"))
        assert got == _NAME_REFUSED, f"{label} clientName answered {got!r}, expected {_NAME_REFUSED!r}"

    named = oidc.register_client(
        clientName=ctx.unique_name("sim2real-oidc-named-"), clientType="public"
    )
    client_id, secret = _credentials(named)
    assert named["clientSecretExpiresAt"] > named["clientIdIssuedAt"], (
        f"secret expiry {named['clientSecretExpiresAt']!r} is not after issue {named['clientIdIssuedAt']!r}"
    )

    lookup = _answer(
        lambda: oidc.create_token(
            clientId=client_id,
            clientSecret=secret,
            grantType=_DEVICE_GRANT,
            deviceCode=ctx.unique_name("sim2real-oidc-unissued-code-"),
        )
    )
    assert lookup == ("InvalidGrantException", "Invalid device code provided"), (
        f"the named client's device code grant answered {lookup!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
