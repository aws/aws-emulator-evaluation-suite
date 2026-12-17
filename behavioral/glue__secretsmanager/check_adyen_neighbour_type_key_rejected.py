"""adyen-neighbour-type-key-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'adyen-neighbour-type-key-rejected'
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


def _glue_owned_secrets(sm, connection: str) -> list[str]:
    """ARNs of Glue-owned secrets whose name mentions ``connection``, deleted ones included."""
    arns: list[str] = []
    pages = sm.get_paginator("list_secrets").paginate(IncludePlannedDeletion=True)
    for page in pages:
        arns.extend(s["ARN"] for s in page["SecretList"]
                    if s.get("OwningService") == "glue" and connection in s["Name"])
    return arns


def _until_listed(sm, connection: str, *, budget_s: float = 60.0) -> list[str]:
    """Poll the Glue-owned secrets listing until one names ``connection``."""
    deadline = time.monotonic() + budget_s
    while True:
        arns = _glue_owned_secrets(sm, connection)
        if arns:
            return arns
        if time.monotonic() > deadline:
            raise AssertionError(f"no Glue-owned secret for the connection listed in {budget_s}s")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An Adyen connection refuses its credential under `apiKey` and leaves no Glue-owned secret behind;
    under the documented `api_key` key the same request stores the credential in one.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/adyen-configuring-connections.html
    """
    glue = ctx.client("glue")
    sm = ctx.client("secretsmanager")
    url = glue.describe_connection_type(ConnectionType="ADYEN")[
        "ConnectionProperties"]["URL"]["DefaultValue"]
    credential = f"adyen-{ctx.unique_name('c')}"

    def attempt(name: str, key: str):
        return glue.create_connection(
            ConnectionInput={
                "Name": name,
                "ConnectionType": "ADYEN",
                "ConnectionProperties": {"URL": url},
                "AuthenticationConfiguration": {
                    "AuthenticationType": "CUSTOM",
                    "CustomAuthenticationCredentials": {key: credential},
                },
                "ValidateCredentials": False,
            },
            Tags={"sim2real": CHECK})

    refused = ctx.unique_name("sim2real-xsvc-adyen-bad-")
    ctx.on_cleanup(lambda: _drop_connection(glue, sm, refused, []))
    got = _refusal(lambda: attempt(refused, "apiKey"))
    assert got == ("InvalidInputException",
                   "[apiKey are not allowed in the request object.]"), (
        f"an Adyen credential under 'apiKey' gave {got!r}")

    accepted = ctx.unique_name("sim2real-xsvc-adyen-ok-")
    known: list[str] = []
    ctx.on_cleanup(lambda: _drop_connection(glue, sm, accepted, known))
    attempt(accepted, "api_key")
    secret_arn = glue.get_connection(Name=accepted)["Connection"][
        "AuthenticationConfiguration"]["SecretArn"]
    known.append(secret_arn)

    stored = json.loads(sm.get_secret_value(SecretId=secret_arn)["SecretString"])
    assert stored == {"api_key": credential}, (
        f"the Glue-owned secret holds keys {sorted(stored)!r}; expected exactly ['api_key'] "
        f"carrying the inline credential")

    listed = _until_listed(sm, accepted)
    assert listed == [secret_arn], (
        f"{len(listed)} Glue-owned secret(s) listed for the accepted connection; expected its one")
    leaked = _glue_owned_secrets(sm, refused)
    assert leaked == [], f"the refused connection left {len(leaked)} Glue-owned secret(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
