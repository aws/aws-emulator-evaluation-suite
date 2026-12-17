"""connection-referencing-customer-secret-leaves-it-intact."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "connection-referencing-customer-secret-leaves-it-intact"
GROUP = "connection-credentials"
SERVICES = ["glue", "secretsmanager"]

# A host that never resolves, so no credential can leave AWS even if validation were attempted.
_SOURCE_URL = "https://api.example.invalid/v1"


def _apollo(name: str, auth: dict) -> dict:
    return {
        "Name": name,
        "ConnectionType": "APOLLO",
        "ConnectionProperties": {"URL": _SOURCE_URL},
        "AuthenticationConfiguration": {"AuthenticationType": "CUSTOM", **auth},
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


def _await_scheduled(sm, arn: str, budget_s: float) -> None:
    """Return once DescribeSecret shows ``arn`` scheduled for deletion; raise when it never is."""
    deadline = time.monotonic() + budget_s
    while True:
        if sm.describe_secret(SecretId=arn).get("DeletedDate"):
            return
        if time.monotonic() > deadline:
            raise AssertionError("the twin's Glue-owned secret was never scheduled for deletion")
        time.sleep(2)


def _await_listed(sm, account: str, name: str, secret_name: str, budget_s: float) -> None:
    """Return once the filtered listing for connection ``name`` shows ``secret_name``."""
    deadline = time.monotonic() + budget_s
    while secret_name not in _glue_secret_names(sm, account, name):
        if time.monotonic() > deadline:
            raise AssertionError("ListSecrets never showed the twin connection's Glue secret")
        time.sleep(2)


def _assert_untouched(sm, arn: str, api_key: str) -> None:
    """The customer secret is not scheduled, has no owning service and still holds its key."""
    kept = sm.describe_secret(SecretId=arn)
    assert "DeletedDate" not in kept, "deleting the connection scheduled the customer's secret"
    assert kept.get("OwningService") is None, (
        f"the customer secret now reports OwningService {kept.get('OwningService')!r}"
    )
    value = json.loads(sm.get_secret_value(SecretId=arn)["SecretString"])
    assert value == {"apiKey": api_key}, (
        f"the customer secret's content changed to keys {sorted(value)!r}"
    )


def _drop_connection(glue, name: str) -> None:
    try:
        glue.delete_connection(ConnectionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFoundException":
            raise


def _drop_secret(sm, arn: str) -> None:
    try:
        sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_connection_then_secret(glue, sm, name: str, held: dict) -> None:
    _drop_connection(glue, name)
    if held.get("secret"):
        _drop_secret(sm, held["secret"])


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A connection that references the customer's own secret keeps that ARN, makes no secret of
    its own, and its deletion leaves the secret readable, while a twin's Glue-owned one is scheduled.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/connection-properties-secrets-manager.html
    """
    glue = ctx.client("glue")
    sm = ctx.client("secretsmanager")
    api_key = f"apollo-test-{uuid.uuid4().hex}"

    secret_name = ctx.unique_name("sim2real-xsvc-apollo-key-")
    mine = sm.create_secret(
        Name=secret_name,
        Description="sim2real Apollo API key",
        SecretString=json.dumps({"apiKey": api_key}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ARN"]
    ctx.on_cleanup(lambda: _drop_secret(sm, mine))

    referencing = ctx.unique_name("sim2real-xsvc-apollo-ref-")
    ctx.on_cleanup(lambda: _drop_connection(glue, referencing))
    glue.create_connection(
        ConnectionInput=_apollo(referencing, {"SecretArn": mine}), Tags={"sim2real": CHECK}
    )

    twin = ctx.unique_name("sim2real-xsvc-apollo-own-")
    held: dict = {}
    ctx.on_cleanup(lambda: _drop_connection_then_secret(glue, sm, twin, held))
    glue.create_connection(
        ConnectionInput=_apollo(twin, {"CustomAuthenticationCredentials": {"apiKey": api_key}}),
        Tags={"sim2real": CHECK},
    )
    twin_secret = glue.get_connection(Name=twin)["Connection"]["AuthenticationConfiguration"].get(
        "SecretArn"
    )
    assert twin_secret and twin_secret != mine, "the twin connection names no secret of its own"
    held["secret"] = twin_secret

    auth = glue.get_connection(Name=referencing)["Connection"]["AuthenticationConfiguration"]
    assert auth.get("SecretArn") == mine, (
        "the referencing connection does not return the customer secret's ARN as its SecretArn"
    )
    # The listing finds the twin's Glue-owned secret, so an empty one for the referencing
    # connection means Glue made none for it.
    twin_name = sm.describe_secret(SecretId=twin_secret)["Name"]
    _await_listed(sm, ctx.account, twin, twin_name, budget_s=min(120.0, ctx.time_left() - 60))
    own_made = _glue_secret_names(sm, ctx.account, referencing)
    assert own_made == [], f"Glue made {len(own_made)} secret(s) for a connection given a SecretArn"

    glue.delete_connection(ConnectionName=twin)
    glue.delete_connection(ConnectionName=referencing)

    # The barrier follows both deletes: the twin's owned secret is scheduled for deletion.
    _await_scheduled(sm, twin_secret, budget_s=min(120.0, ctx.time_left() - 60))

    # Repeated reads over several seconds, so a later asynchronous scheduling is still seen.
    for _ in range(4):
        _assert_untouched(sm, mine, api_key)
        time.sleep(5)
    _assert_untouched(sm, mine, api_key)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
