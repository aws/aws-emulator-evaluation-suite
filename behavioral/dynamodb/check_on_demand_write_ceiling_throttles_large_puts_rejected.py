"""on-demand-write-ceiling-throttles-large-puts-rejected."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "on-demand-write-ceiling-throttles-large-puts-rejected"
GROUP = "capacity"
SERVICES = ["dynamodb"]

# About 372 KB per item, so each put costs several hundred write request units against a
# ceiling of one unit per second; a dozen such puts outrun any retained burst.
_PAYLOAD = "w" * 380_000
_PUT_ATTEMPTS = 12
_CEILING_MESSAGE = "Throughput exceeds the maximum OnDemandThroughput configured on table or index"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_active(ddb, table: str, ctx) -> dict:
    left = ctx.time_left()
    cap = 240.0 if left is None else max(5.0, min(240.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        desc = ddb.describe_table(TableName=table)["Table"]
        if desc["TableStatus"] == "ACTIVE":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"table stayed {desc['TableStatus']!r} for {cap:.0f}s")
        time.sleep(2)


def _present(ddb, table: str, key: str) -> bool:
    got = ddb.get_item(TableName=table, Key={"pk": {"S": key}}, ConsistentRead=True,
                       ProjectionExpression="pk")
    return "Item" in got


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An on-demand table capped at one write request unit throttles large puts with
    ThrottlingException and a TableWriteMaxOnDemandThroughputExceeded reason naming the table; the
    refused put stores nothing, and once the ceiling is removed the identical put is stored.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/on-demand-capacity-mode-max-throughput.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/throttling-ondemand-capacity-exceeded-mitigation.html
    """
    # A throttle has to reach the check instead of being absorbed by SDK retries.
    single = ctx.client("dynamodb", config=Config(retries={"total_max_attempts": 1}))
    ddb = ctx.client("dynamodb")

    table = ctx.unique_name("sim2real-odwcap-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        OnDemandThroughput={"MaxWriteRequestUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    desc = _wait_active(ddb, table, ctx)
    table_arn = desc["TableArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:dynamodb:{re.escape(ctx.region)}:{ctx.account}:table/{re.escape(table)}",
        table_arn,
    ), (
        f"the table ARN has an unexpected form: {table_arn!r}"
    )
    ceiling = desc.get("OnDemandThroughput", {}).get("MaxWriteRequestUnits")
    assert ceiling == 1, f"the table reports a write ceiling of {ceiling!r}, expected 1"

    # Legal neighbour: a tiny put costs one unit and is accepted under the same ceiling.
    tiny = single.put_item(TableName=table, Item={"pk": {"S": "tiny"}},
                           ReturnConsumedCapacity="TOTAL")
    assert tiny["ConsumedCapacity"]["CapacityUnits"] == 1.0, (
        f"a tiny put was billed {tiny['ConsumedCapacity']!r}, expected 1.0 unit"
    )

    stored: list[str] = []
    refused_key = None
    refusal = None
    for n in range(_PUT_ATTEMPTS):
        key = f"bulk-{n:02d}"
        try:
            single.put_item(TableName=table, Item={"pk": {"S": key}, "body": {"S": _PAYLOAD}})
        except ClientError as exc:
            refused_key, refusal = key, exc.response
            break
        stored.append(key)

    assert refusal is not None, (
        f"all {_PUT_ATTEMPTS} puts of a ~372 KB item were accepted under a one-unit write ceiling"
    )
    err = refusal["Error"]
    assert (err["Code"], err["Message"]) == ("ThrottlingException", _CEILING_MESSAGE), (
        f"the over-ceiling put was refused with {(err['Code'], err['Message'])!r}"
    )
    reasons = [(r.get("reason"), r.get("resource")) for r in refusal.get("throttlingReasons", [])]
    assert reasons == [("TableWriteMaxOnDemandThroughputExceeded", table_arn)], (
        f"ThrottlingReasons were {[r for r, _ in reasons]!r} with "
        f"{sum(1 for _, a in reasons if a == table_arn)} of {len(reasons)} naming this table"
    )

    assert not _present(ddb, table, refused_key), f"the throttled put of {refused_key!r} was stored"
    missing = [k for k in stored if not _present(ddb, table, k)]
    assert not missing, f"accepted puts {missing!r} are not readable"

    ddb.update_table(TableName=table, OnDemandThroughput={"MaxWriteRequestUnits": -1})
    lifted = _wait_active(ddb, table, ctx).get("OnDemandThroughput", {}).get("MaxWriteRequestUnits")
    assert lifted == -1, f"after removing the ceiling the table reports {lifted!r}, expected -1"

    # The removed ceiling may take a moment to reach the write path; retry only its throttle.
    landed = None
    delay = 2.0
    for _ in range(8):
        try:
            single.put_item(TableName=table, Item={"pk": {"S": refused_key}, "body": {"S": _PAYLOAD}})
            landed = True
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottlingException":
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    assert landed, "the identical put was still throttled after the write ceiling was removed"
    body = ddb.get_item(TableName=table, Key={"pk": {"S": refused_key}}, ConsistentRead=True)
    assert body.get("Item", {}).get("body") == {"S": _PAYLOAD}, (
        f"the re-sent put of {refused_key!r} did not store its full body"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
