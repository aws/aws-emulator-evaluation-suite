"""start-device-authorization-malformed-start-url-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-device-authorization-malformed-start-url-rejected"
GROUP = "validation"
SERVICES = ["sso-oidc"]

_CLIENT_ID = re.compile(r"[A-Za-z0-9_-]{16,128}")
_CLIENT_SECRET = re.compile(r"[A-Za-z0-9._-]{32,4096}")
# Well-formed, but names an identity store id no instance can hold.
_UNRESOLVED_START_URL = "https://d-0000000000.awsapps.com/start"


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
    """StartDeviceAuthorization rejects a startUrl that is not a URL as InvalidRequestException
    "Invalid start url provided", a refusal of its own: a well-formed startUrl that resolves to no
    instance gets the generic "Invalid request" from the same registered client.
    """
    oidc = ctx.client("sso-oidc")
    reg = oidc.register_client(clientName=ctx.unique_name("sim2real-oidc-start-"), clientType="public")
    client_id, secret = _credentials(reg)

    def start(url: str):
        return lambda: oidc.start_device_authorization(
            clientId=client_id, clientSecret=secret, startUrl=url
        )

    unresolved = _answer(start(_UNRESOLVED_START_URL))
    assert unresolved == ("InvalidRequestException", "Invalid request"), (
        f"a well-formed startUrl naming no instance answered {unresolved!r}"
    )

    malformed = _answer(start("sim2real-not-a-url"))
    assert malformed == ("InvalidRequestException", "Invalid start url provided"), (
        f"a startUrl that is not a URL answered {malformed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
