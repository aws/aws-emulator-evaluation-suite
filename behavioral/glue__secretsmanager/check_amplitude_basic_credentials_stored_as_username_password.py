"""amplitude-basic-credentials-stored-as-username-password."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'amplitude-basic-credentials-stored-as-username-password'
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


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Basic credentials given inline for an Amplitude connection are written to a Glue-owned secret
    under the `USERNAME` and `PASSWORD` keys the connector reads.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/amplitude-configuring-connections.html
    """
    glue = ctx.client("glue")
    sm = ctx.client("secretsmanager")
    described = glue.describe_connection_type(ConnectionType="AMPLITUDE")
    url = described["ConnectionProperties"]["URL"]["DefaultValue"]
    basic = described["AuthenticationConfiguration"]["BasicAuthenticationProperties"]
    assert sorted(basic) == ["PASSWORD", "USERNAME"], (
        f"Amplitude's basic authentication properties are {sorted(basic)!r}")

    conn = ctx.unique_name("sim2real-xsvc-amplitude-")
    user = f"user-{ctx.unique_name('u')}"
    password = f"pw-{ctx.unique_name('p')}"
    known: list[str] = []
    ctx.on_cleanup(lambda: _drop_connection(glue, sm, conn, known))
    glue.create_connection(
        ConnectionInput={
            "Name": conn,
            "ConnectionType": "AMPLITUDE",
            "ConnectionProperties": {"URL": url},
            "AuthenticationConfiguration": {
                "AuthenticationType": "BASIC",
                "BasicAuthenticationCredentials": {"Username": user, "Password": password},
            },
            "ValidateCredentials": False,
        },
        Tags={"sim2real": CHECK})

    connection = glue.get_connection(Name=conn)["Connection"]
    secret_arn = connection["AuthenticationConfiguration"]["SecretArn"]
    known.append(secret_arn)
    assert connection["AuthenticationConfiguration"]["AuthenticationType"] == "BASIC", (
        f"stored auth type {connection['AuthenticationConfiguration']['AuthenticationType']!r}")
    assert connection["ConnectionProperties"].get("URL") == url, (
        "the connection does not keep the URL it was created with")

    owner = sm.describe_secret(SecretId=secret_arn).get("OwningService")
    assert owner == "glue", f"the connection's secret is owned by {owner!r}, not 'glue'"
    stored = json.loads(sm.get_secret_value(SecretId=secret_arn)["SecretString"])
    assert sorted(stored) == ["PASSWORD", "USERNAME"], (
        f"the Glue-owned secret holds keys {sorted(stored)!r}; expected PASSWORD and USERNAME")
    assert stored["USERNAME"] == user and stored["PASSWORD"] == password, (
        "the secret's USERNAME/PASSWORD values are not the credentials given inline "
        f"(user matches: {stored['USERNAME'] == user}, password matches: "
        f"{stored['PASSWORD'] == password})")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
