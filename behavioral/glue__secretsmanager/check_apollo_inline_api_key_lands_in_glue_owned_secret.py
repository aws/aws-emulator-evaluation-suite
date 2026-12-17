"""apollo-inline-api-key-lands-in-glue-owned-secret."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'apollo-inline-api-key-lands-in-glue-owned-secret'
GROUP = 'connection-credentials'
SERVICES = ['glue', 'secretsmanager']


def _drop_connection(glue, sm, connection: str, known: list[str], *, budget_s: float = 40.0) -> None:
    """Delete ``connection``, then force-delete its Glue-owned secret and wait until it is gone.

    The secret ARN is ``known[0]`` once read, else it is read from the connection, if one exists.
    """
    secret_arn = known[0] if known else None
    if secret_arn is None:
        try:
            auth = glue.get_connection(Name=connection)["Connection"].get(
                "AuthenticationConfiguration", {})
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "EntityNotFoundException":
                return
            raise
        secret_arn = auth.get("SecretArn")
    try:
        glue.delete_connection(ConnectionName=connection)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFoundException":
            raise
    if secret_arn is None:
        return
    try:
        sm.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sm.describe_secret(SecretId=secret_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the Glue-owned secret still exists {budget_s}s after deletion")
        time.sleep(2.0)


def _until_refused(fn, *, budget_s: float = 60.0) -> tuple[str, str]:
    """Poll ``fn()`` until it is refused and return (code, message); success past the budget raises."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"the call still succeeded {budget_s}s after the deletion")
        time.sleep(1.0)


def _until(read, *, budget_s: float = 60.0):
    """Poll ``read()`` until it returns something truthy, raising when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if value:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"condition not reached within {budget_s}s")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An Apollo connection given its credential inline stores it in a Glue-owned secret under `apiKey`,
    and deleting the connection makes it unreadable and schedules that secret for deletion, so the
    secret's value can no longer be read either.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/apollo-configuring-connections.html
    """
    glue = ctx.client("glue")
    sm = ctx.client("secretsmanager")
    conn = ctx.unique_name("sim2real-xsvc-apollo-")
    credential = f"apollo-{ctx.unique_name('k')}"
    known: list[str] = []
    ctx.on_cleanup(lambda: _drop_connection(glue, sm, conn, known))
    glue.create_connection(
        ConnectionInput={
            "Name": conn,
            "ConnectionType": "APOLLO",
            "ConnectionProperties": {},
            "AuthenticationConfiguration": {
                "AuthenticationType": "CUSTOM",
                "CustomAuthenticationCredentials": {"apiKey": credential},
            },
            "ValidateCredentials": False,
        },
        Tags={"sim2real": CHECK},
    )

    auth = glue.get_connection(Name=conn)["Connection"]["AuthenticationConfiguration"]
    secret_arn = auth["SecretArn"]
    known.append(secret_arn)
    assert auth["AuthenticationType"] == "CUSTOM", f"stored auth type {auth['AuthenticationType']!r}"
    arn_shape = rf"arn:[^:]+:secretsmanager:{re.escape(ctx.region)}:{ctx.account}:secret:.+"
    assert re.fullmatch(arn_shape, secret_arn), (
        f"the connection's SecretArn is not a Secrets Manager ARN in this account and Region: "
        f"{len(secret_arn)} chars")

    described = sm.describe_secret(SecretId=secret_arn)
    assert described.get("OwningService") == "glue", (
        f"the secret behind the connection is owned by {described.get('OwningService')!r}, "
        f"expected 'glue'")
    stored = json.loads(sm.get_secret_value(SecretId=secret_arn)["SecretString"])
    assert stored == {"apiKey": credential}, (
        f"the Glue-owned secret holds keys {sorted(stored)!r}; expected exactly ['apiKey'] "
        f"carrying the credential given inline (value matches: {stored.get('apiKey') == credential})")

    glue.delete_connection(ConnectionName=conn)
    gone = _until_refused(lambda: glue.get_connection(Name=conn))
    assert gone == ("EntityNotFoundException",
                    f"Connection with name {conn} in account {ctx.account} is not found"), (
        f"reading the deleted connection gave {gone!r}")

    scheduled = _until(lambda: sm.describe_secret(SecretId=secret_arn).get("DeletedDate"))
    assert scheduled, "the Glue-owned secret was never scheduled for deletion"
    got = _until_refused(lambda: sm.get_secret_value(SecretId=secret_arn))
    assert got == ("InvalidRequestException",
                   "You can't perform this operation on the secret because it was marked for "
                   "deletion."), f"reading the scheduled secret's value gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
