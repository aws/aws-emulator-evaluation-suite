"""list-vm-entitlements-unknown-environment-not-found."""
from __future__ import annotations

import hashlib
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-vm-entitlements-unknown-environment-not-found"
GROUP = "errors"
SERVICES = ["evs"]

# The refusal names the environment id inside a fixed sentence.
_ENV_ABSENT = re.compile(r"^Environment (env-[a-zA-Z0-9]{10}) was not found$")


def _rejection(request):
    """Send request; return (code, message, response) from its error. Success is a failure."""
    try:
        answer = request()
    except ClientError as problem:
        return (
            problem.response["Error"]["Code"],
            problem.response["Error"].get("Message", ""),
            problem.response,
        )
    raise AssertionError(f"request was accepted although it should be refused: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Listing Windows Server entitlements for an unknown environment id, with a well-formed
    connector id, is refused with ResourceNotFoundException naming the environment id: a
    connector exists only inside an environment, so the environment lookup decides the answer.

    Reference: https://docs.aws.amazon.com/evs/latest/APIReference/API_ListVmEntitlements.html
    """
    evs = ctx.client("evs")
    material = hashlib.sha256(ctx.unique_name("sim2real-evs-ent-").encode()).hexdigest()
    env_id = f"env-{material[:10]}"
    connector_id = f"cnctr-{material[10:20]}"

    listed = set()
    for page in evs.get_paginator("list_environments").paginate():
        listed.update(env["environmentId"] for env in page["environmentSummaries"])
    assert env_id not in listed, f"{env_id!r} unexpectedly names an existing environment"

    code, message, response = _rejection(
        lambda: evs.list_vm_entitlements(
            environmentId=env_id, connectorId=connector_id, entitlementType="WINDOWS_SERVER"
        )
    )
    assert code == "ResourceNotFoundException", f"ListVmEntitlements refused with {code!r}"
    named = _ENV_ABSENT.match(message)
    assert named and named.group(1) == env_id, f"message does not name the environment: {message!r}"
    assert response.get("resourceId") == env_id, (
        f"resourceId member was {response.get('resourceId')!r}, expected the environment id"
    )

    conn_code, conn_message, _ = _rejection(
        lambda: evs.list_environment_connectors(environmentId=env_id)
    )
    assert conn_code == "ResourceNotFoundException", (
        f"ListEnvironmentConnectors for the same id answered {conn_code!r}"
    )
    conn_named = _ENV_ABSENT.match(conn_message)
    assert conn_named and conn_named.group(1) == env_id, (
        f"ListEnvironmentConnectors message does not name the environment: {conn_message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
