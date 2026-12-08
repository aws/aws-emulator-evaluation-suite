"""delete-environment-host-unknown-environment-not-found."""
from __future__ import annotations

import hashlib
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-environment-host-unknown-environment-not-found"
GROUP = "errors"
SERVICES = ["evs"]

# The refusal names the requested environment id inside a fixed sentence.
_NOT_FOUND = re.compile(r"^Environment (env-[a-zA-Z0-9]{10}) was not found$")


def _refusal(fn):
    """Return (code, message, full error response) of the refused call; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""), exc.response
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _environment_ids(evs):
    """Every environment id visible to the caller, across all pages."""
    found = set()
    for page in evs.get_paginator("list_environments").paginate():
        found.update(e["environmentId"] for e in page["environmentSummaries"])
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deleting a well-formed host name from an environment id the account never created is
    refused with ResourceNotFoundException naming that id: the environment lookup precedes any
    host lookup. ListEnvironmentHosts on the id is refused alike, and no environment appears.

    Reference: https://docs.aws.amazon.com/evs/latest/APIReference/API_DeleteEnvironmentHost.html
    """
    evs = ctx.client("evs")
    seed = hashlib.sha256(ctx.unique_name("sim2real-evs-host-").encode()).hexdigest()
    env_id = f"env-{seed[:10]}"
    host_name = f"esx-{seed[10:20]}"

    before = _environment_ids(evs)
    assert env_id not in before, f"generated id {env_id!r} unexpectedly names a live environment"

    code, message, response = _refusal(
        lambda: evs.delete_environment_host(environmentId=env_id, hostName=host_name)
    )
    assert code == "ResourceNotFoundException", f"DeleteEnvironmentHost refused with {code!r}"
    found = _NOT_FOUND.match(message)
    assert found and found.group(1) == env_id, f"message does not name the requested id: {message!r}"
    assert response.get("resourceId") == env_id, (
        f"resourceId member was {response.get('resourceId')!r}, expected the requested id"
    )

    hosts_code, hosts_message, _ = _refusal(
        lambda: evs.list_environment_hosts(environmentId=env_id)
    )
    assert hosts_code == "ResourceNotFoundException", (
        f"ListEnvironmentHosts after the refused delete answered {hosts_code!r}"
    )
    hosts_found = _NOT_FOUND.match(hosts_message)
    assert hosts_found and hosts_found.group(1) == env_id, (
        f"ListEnvironmentHosts message does not name the requested id: {hosts_message!r}"
    )

    after = _environment_ids(evs)
    assert env_id not in after, "the refused host delete left an environment under the requested id"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
