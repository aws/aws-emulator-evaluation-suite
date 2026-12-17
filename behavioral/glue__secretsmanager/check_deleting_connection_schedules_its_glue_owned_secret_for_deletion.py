"""deleting-connection-schedules-its-glue-owned-secret-for-deletion."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleting-connection-schedules-its-glue-owned-secret-for-deletion"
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


def _await_scheduled(sm, arn: str, budget_s: float) -> dict:
    """DescribeSecret polled until the secret carries a DeletedDate; raises when it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        described = sm.describe_secret(SecretId=arn)
        if described.get("DeletedDate"):
            return described
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the Glue-owned secret was not scheduled for deletion within {budget_s:.0f} s"
            )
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


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """Deleting an APOLLO connection schedules the Secrets Manager secret Glue created for it
    for deletion, after which the secret's value can no longer be read.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/apollo-configuring-connections.html
    """
    glue = ctx.client("glue")
    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-xsvc-apollo-")
    api_key = f"apollo-test-{uuid.uuid4().hex}"
    held: dict = {}

    ctx.on_cleanup(lambda: _drop_connection_then_secret(glue, sm, name, held))
    glue.create_connection(
        ConnectionInput={
            "Name": name,
            "ConnectionType": "APOLLO",
            "ConnectionProperties": {"URL": _SOURCE_URL},
            "AuthenticationConfiguration": {
                "AuthenticationType": "CUSTOM",
                "CustomAuthenticationCredentials": {"apiKey": api_key},
            },
            "ValidateCredentials": False,
        },
        Tags={"sim2real": CHECK},
    )
    secret_arn = glue.get_connection(Name=name)["Connection"]["AuthenticationConfiguration"].get(
        "SecretArn"
    )
    assert secret_arn, "the connection names no SecretArn"
    held["secret"] = secret_arn

    live = sm.describe_secret(SecretId=secret_arn)
    assert live.get("OwningService") == "glue", (
        f"the connection's secret is owned by {live.get('OwningService')!r}, expected 'glue'"
    )
    assert "DeletedDate" not in live, "the secret was already scheduled for deletion before the delete"
    before = json.loads(sm.get_secret_value(SecretId=secret_arn)["SecretString"])
    assert before == {"apiKey": api_key}, f"the live secret holds keys {sorted(before)!r}"

    glue.delete_connection(ConnectionName=name)
    gone = _refusal(lambda: glue.get_connection(Name=name))
    assert gone == (
        "EntityNotFoundException",
        f"Connection with name {name} in account {ctx.account} is not found",
    ), f"GetConnection after the delete answered {gone!r}"

    scheduled = _await_scheduled(sm, secret_arn, budget_s=min(120.0, ctx.time_left() - 30))
    assert scheduled["ARN"] == secret_arn, "DescribeSecret answered for another secret"

    read = _refusal(lambda: sm.get_secret_value(SecretId=secret_arn))
    assert read == (
        "InvalidRequestException",
        "You can't perform this operation on the secret because it was marked for deletion.",
    ), f"reading the scheduled secret answered {read!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
