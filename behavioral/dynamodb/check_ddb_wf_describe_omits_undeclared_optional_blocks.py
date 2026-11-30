"""ddb-wf-describe-omits-undeclared-optional-blocks."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-wf-describe-omits-undeclared-optional-blocks"
GROUP = "representation"
SERVICES = ["dynamodb"]

#: Optional blocks a stream-enabling UpdateTable never touches; they must stay ABSENT through it.
_OTHER_BLOCKS = ["SSEDescription", "TableClassSummary", "OnDemandThroughput", "Replicas",
                 "RestoreSummary", "GlobalTableVersion", "ArchivalSummary",
                 "LocalSecondaryIndexes", "GlobalSecondaryIndexes"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateTable enabling a stream materializes only the stream blocks in DescribeTable.

    Every other undeclared optional block stays ABSENT across the transition, not filled in
    alongside the one the caller actually asked for.
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddbwf-omit-")
    ddb.create_table(
        TableName=name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"},
                   {"AttributeName": "timestamp", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"},
                              {"AttributeName": "timestamp", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})

    before = ddb.describe_table(TableName=name)["Table"]
    invented_before = sorted(k for k in [*_OTHER_BLOCKS, "StreamSpecification", "LatestStreamArn"]
                             if k in before)
    assert not invented_before, (
        f"a freshly created table already carries undeclared block(s) {invented_before!r}"
    )

    ddb.update_table(
        TableName=name,
        StreamSpecification={"StreamEnabled": True, "StreamViewType": "NEW_AND_OLD_IMAGES"},
    )
    after = _wait_active(ddb, name)

    assert after.get("StreamSpecification") == {
        "StreamEnabled": True, "StreamViewType": "NEW_AND_OLD_IMAGES"
    }, f"StreamSpecification after enabling a stream is {after.get('StreamSpecification')!r}"
    stream_arn = after.get("LatestStreamArn", "")
    assert stream_arn.startswith(f"{after['TableArn']}/stream/"), (
        f"LatestStreamArn {stream_arn!r} does not name a stream of table {after['TableArn']!r}"
    )

    invented_after = sorted(k for k in _OTHER_BLOCKS if k in after)
    assert not invented_after, (
        f"enabling a stream also invented sibling block(s) {invented_after!r} with value(s) "
        f"{[after[k] for k in invented_after]!r}; a property nobody declared must stay absent, "
        f"not present-and-empty, across an unrelated UpdateTable"
    )


def _wait_active(ddb, name: str, deadline_s: int = 240) -> dict:
    """Poll DescribeTable until the table has settled back to ACTIVE after an UpdateTable call."""
    import time

    end = time.time() + deadline_s
    while time.time() < end:
        t = ddb.describe_table(TableName=name)["Table"]
        if t["TableStatus"] == "ACTIVE":
            return t
        time.sleep(3)
    raise AssertionError(f"{name} never settled to ACTIVE within {deadline_s}s")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
