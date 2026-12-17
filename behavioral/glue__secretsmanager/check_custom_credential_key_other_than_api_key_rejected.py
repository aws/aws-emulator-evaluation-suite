"""custom-credential-key-other-than-api-key-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-credential-key-other-than-api-key-rejected"
GROUP = "connection-credentials"
SERVICES = ["glue", "secretsmanager"]

# A host that never resolves, so no credential can leave AWS even if validation were attempted.
_SOURCE_URL = "https://api.example.invalid/v1"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _apollo_input(name: str, credentials: dict) -> dict:
    return {
        "Name": name,
        "ConnectionType": "APOLLO",
        "ConnectionProperties": {"URL": _SOURCE_URL},
        "AuthenticationConfiguration": {
            "AuthenticationType": "CUSTOM",
            "CustomAuthenticationCredentials": credentials,
        },
        "ValidateCredentials": False,
    }


def _glue_secret_names(sm, account: str, name: str) -> list[str]:
    """Names of every secret, scheduled ones included, that Glue made for connection ``name``."""
    prefix = f"glue!{account}-{name}-"
    found = []
    pages = sm.get_paginator("list_secrets").paginate(
        IncludePlannedDeletion=True, Filters=[{"Key": "name", "Values": [prefix]}]
    )
    for page in pages:
        found.extend(s["Name"] for s in page["SecretList"] if s["Name"].startswith(prefix))
    return found


def _await_listed(sm, account: str, name: str, secret_name: str, budget_s: float) -> None:
    """Return once the filtered listing for connection ``name`` shows ``secret_name``."""
    deadline = time.monotonic() + budget_s
    while secret_name not in _glue_secret_names(sm, account, name):
        if time.monotonic() > deadline:
            raise AssertionError("ListSecrets never showed the accepted connection's Glue secret")
        time.sleep(2)


def _drop_connection_then_secret(glue, sm, name: str, held: dict) -> None:
    try:
        glue.delete_connection(ConnectionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFoundException":
            raise
    arn = held.get("secret")
    if arn:
        try:
            sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An APOLLO connection whose inline credentials carry a key besides apiKey is refused, and
    Glue creates neither the connection nor a secret; the same request with apiKey alone succeeds.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/apollo-configuring-connections.html
    """
    glue = ctx.client("glue")
    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-xsvc-apollo-")
    api_key = f"apollo-test-{uuid.uuid4().hex}"
    held: dict = {}

    ctx.on_cleanup(lambda: _drop_connection_then_secret(glue, sm, name, held))
    got = _refusal(lambda: glue.create_connection(
        ConnectionInput=_apollo_input(name, {"apiKey": api_key, "token": "unexpected"}),
        Tags={"sim2real": CHECK},
    ))
    assert got == ("InvalidInputException", "[token are not allowed in the request object.]"), (
        f"an extra credential key was answered with {got!r}"
    )

    missing = _refusal(lambda: glue.get_connection(Name=name))
    assert missing == (
        "EntityNotFoundException",
        f"Connection with name {name} in account {ctx.account} is not found",
    ), f"after the refused create, GetConnection answered {missing!r}"
    leaked = _glue_secret_names(sm, ctx.account, name)
    assert leaked == [], f"the refused create still left {len(leaked)} Glue secret(s) behind"

    created = glue.create_connection(
        ConnectionInput=_apollo_input(name, {"apiKey": api_key}), Tags={"sim2real": CHECK}
    )
    assert created.get("CreateConnectionStatus") == "READY", (
        f"the apiKey-only create returned status {created.get('CreateConnectionStatus')!r}"
    )
    secret_arn = glue.get_connection(Name=name)["Connection"]["AuthenticationConfiguration"].get(
        "SecretArn"
    )
    assert secret_arn, "the apiKey-only connection names no SecretArn"
    held["secret"] = secret_arn
    stored = json.loads(sm.get_secret_value(SecretId=secret_arn)["SecretString"])
    assert stored == {"apiKey": api_key}, (
        f"the accepted connection's secret holds keys {sorted(stored)!r}, expected ['apiKey']"
    )
    # The same listing that was empty after the refusal finds the secret the accepted create made.
    listed_name = sm.describe_secret(SecretId=secret_arn)["Name"]
    _await_listed(sm, ctx.account, name, listed_name, budget_s=min(120.0, ctx.time_left() - 30))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
