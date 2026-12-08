"""update-source-server-replication-type-unowned-server-rejected."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-source-server-replication-type-unowned-server-rejected"
GROUP = "replication-type"
SERVICES = ["mgn"]


def _rejection(op):
    """The ClientError ``op`` raises; a success is itself a failure, quoting the response."""
    try:
        out = op()
    except ClientError as exc:
        return exc
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _matching_servers(mgn, sid: str) -> list:
    found, token = [], None
    while True:
        req = {"filters": {"sourceServerIDs": [sid]}}
        if token:
            req["nextToken"] = token
        resp = mgn.describe_source_servers(**req)
        found += [
            (item.get("sourceServerID"), item.get("replicationType"))
            for item in resp.get("items", [])
        ]
        token = resp.get("nextToken")
        if not token:
            return found


@tags(
    "axis:precedence",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
    "requires:mgn-initialized",
)
def run(ctx) -> None:
    """For a source server id the account does not hold, SNAPSHOT_SHIPPING is refused as not
    found; AGENT_BASED breaks both the type and the id, and its conflict wins over the losing
    ResourceNotFoundException. No server appears under that id.
    """
    mgn = ctx.client("mgn")
    marker = ctx.unique_name("sim2real-ssrt-")
    sid = "s-" + hashlib.sha256(marker.encode()).hexdigest()[:17]

    exc = _rejection(
        lambda: mgn.update_source_server_replication_type(
            sourceServerID=sid, replicationType="SNAPSHOT_SHIPPING"
        )
    )
    got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    assert got == (
        "ResourceNotFoundException",
        f"Source server with Id: '{sid}' was not found",
    ), f"UpdateSourceServerReplicationType to SNAPSHOT_SHIPPING answered {got!r}"
    assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 404, (
        f"HTTP status {exc.response['ResponseMetadata']['HTTPStatusCode']!r}, expected 404"
    )

    # Two breaks: the type refusal wins over the id's ResourceNotFoundException.
    other = _rejection(
        lambda: mgn.update_source_server_replication_type(
            sourceServerID=sid, replicationType="AGENT_BASED"
        )
    )
    seen = (other.response["Error"]["Code"], other.response["Error"].get("Message"))
    assert seen == (
        "ConflictException",
        "API UpdateSourceServerReplicationType not executed because server replication type is "
        "not valid for this API - see API documentation for details",
    ), f"UpdateSourceServerReplicationType to AGENT_BASED answered {seen!r}"
    assert other.response["ResponseMetadata"]["HTTPStatusCode"] == 409, (
        f"HTTP status {other.response['ResponseMetadata']['HTTPStatusCode']!r}, expected 409"
    )

    servers = _matching_servers(mgn, sid)
    assert servers == [], f"the refused id lists as a source server: {servers!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
