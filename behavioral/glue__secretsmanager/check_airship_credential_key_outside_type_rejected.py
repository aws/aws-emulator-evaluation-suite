"""airship-credential-key-outside-type-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'airship-credential-key-outside-type-rejected'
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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _connection_names(glue) -> set[str]:
    names: set[str] = set()
    for page in glue.get_paginator("get_connections").paginate():
        names.update(c["Name"] for c in page["ConnectionList"])
    return names


def _until_listing(glue, connection: str, *, budget_s: float = 60.0) -> set[str]:
    """Poll GetConnections until it lists ``connection`` and return the names it listed."""
    deadline = time.monotonic() + budget_s
    while True:
        names = _connection_names(glue)
        if connection in names:
            return names
        if time.monotonic() > deadline:
            raise AssertionError(f"the accepted connection is missing from GetConnections after {budget_s}s")
        time.sleep(2.0)


def _airship_input(name: str, url: str, credentials: dict) -> dict:
    return {
        "Name": name,
        "ConnectionType": "AIRSHIP",
        "ConnectionProperties": {"URL": url},
        "AuthenticationConfiguration": {
            "AuthenticationType": "CUSTOM",
            "CustomAuthenticationCredentials": credentials,
        },
        "ValidateCredentials": False,
    }


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Glue refuses an Airship credential under a key the type does not define and creates nothing,
    while the same connection with its `access_token` key lands in a Glue-owned secret.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/airship-configuring-connections.html
    """
    glue = ctx.client("glue")
    sm = ctx.client("secretsmanager")
    url = glue.describe_connection_type(ConnectionType="AIRSHIP")[
        "ConnectionProperties"]["URL"]["DefaultValue"]
    token = f"airship-{ctx.unique_name('t')}"

    refused = ctx.unique_name("sim2real-xsvc-airship-bad-")
    ctx.on_cleanup(lambda: _drop_connection(glue, sm, refused, []))
    got = _refusal(lambda: glue.create_connection(
        ConnectionInput=_airship_input(refused, url, {"apiKey": token}),
        Tags={"sim2real": CHECK}))
    assert got == ("InvalidInputException",
                   "[apiKey are not allowed in the request object.]"), (
        f"an Airship credential under 'apiKey' gave {got!r}")

    accepted = ctx.unique_name("sim2real-xsvc-airship-ok-")
    known: list[str] = []
    ctx.on_cleanup(lambda: _drop_connection(glue, sm, accepted, known))
    glue.create_connection(
        ConnectionInput=_airship_input(accepted, url, {"access_token": token}),
        Tags={"sim2real": CHECK})
    secret_arn = glue.get_connection(Name=accepted)["Connection"][
        "AuthenticationConfiguration"]["SecretArn"]
    known.append(secret_arn)

    owner = sm.describe_secret(SecretId=secret_arn).get("OwningService")
    assert owner == "glue", f"the accepted connection's secret is owned by {owner!r}, not 'glue'"
    stored = json.loads(sm.get_secret_value(SecretId=secret_arn)["SecretString"])
    assert stored.get("access_token") == token, (
        f"the Glue-owned secret holds keys {sorted(stored)!r}; expected 'access_token' "
        f"carrying the inline credential")
    assert "apiKey" not in stored, f"the secret carries the refused key: {sorted(stored)!r}"

    names = _until_listing(glue, accepted)
    assert refused not in names, "the refused connection was created anyway"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
