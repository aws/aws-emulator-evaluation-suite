"""remove-source-server-action-unowned-server-rejected."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "remove-source-server-action-unowned-server-rejected"
GROUP = "post-launch-actions"
SERVICES = ["mgn"]


def _refused(call) -> ClientError:
    """Return the ClientError ``call`` raised; raise when it succeeded instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the call was accepted, though a refusal was expected: {answer!r}")


def _server_ids(mgn, wanted: list) -> list:
    """Source server ids DescribeSourceServers returns for a filter on ``wanted``."""
    ids = []
    pages = mgn.get_paginator("describe_source_servers").paginate(
        filters={"sourceServerIDs": wanted}
    )
    for page in pages:
        ids.extend(item.get("sourceServerID") for item in page.get("items", []))
    return ids


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
    "requires:mgn-initialized",
)
def run(ctx) -> None:
    """Removing a post-launch action from a source server id the account does not hold is
    refused as not found, never treated as an idempotent no-op, and no server appears.
    """
    mgn = ctx.client("mgn")
    seed = ctx.unique_name("sim2real-rsa-")
    absent_server = "s-" + hashlib.sha256(seed.encode()).hexdigest()[:17]

    before = _server_ids(mgn, [absent_server])
    assert before == [], f"the generated id already names a source server: {before!r}"

    exc = _refused(
        lambda: mgn.remove_source_server_action(
            sourceServerID=absent_server, actionID="cleanupstep7"
        )
    )
    code, message = exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    assert (code, message) == (
        "ResourceNotFoundException",
        f"Source server with Id: '{absent_server}' was not found",
    ), f"RemoveSourceServerAction for an id the account does not hold answered {(code, message)!r}"
    status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 404, f"the refusal carried HTTP {status!r}, expected 404"
    named = (exc.response.get("resourceType"), exc.response.get("resourceId"))
    assert named == ("Source server", absent_server), f"the refusal named {named!r}"

    again = _refused(
        lambda: mgn.remove_source_server_action(
            sourceServerID=absent_server, actionID="cleanupstep7"
        )
    )
    repeat = (again.response["Error"]["Code"], again.response["Error"].get("Message"))
    assert repeat == (code, message), (
        f"a repeated removal answered {repeat!r}, not {(code, message)!r}"
    )

    after = _server_ids(mgn, [absent_server])
    assert after == [], f"a source server appeared after the refused removal: {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
