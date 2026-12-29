"""on-demand-read-ceiling-throttles-consistent-gets-rejected."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "on-demand-read-ceiling-throttles-consistent-gets-rejected"
GROUP = "capacity"
SERVICES = ["dynamodb"]

# About 372 KB, so one strongly consistent read of it costs 93 read request units; twenty such
# reads far exceed a one-unit read ceiling plus any burst it retains.
_PAYLOAD = "r" * 380_000
_READ_ATTEMPTS = 20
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


def _until_active(ddb, table: str, ctx) -> dict:
    left = ctx.time_left()
    cap = 240.0 if left is None else max(5.0, min(240.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        table_desc = ddb.describe_table(TableName=table)["Table"]
        if table_desc["TableStatus"] == "ACTIVE":
            return table_desc
        if time.monotonic() > deadline:
            raise AssertionError(f"table remained {table_desc['TableStatus']!r} past {cap:.0f}s")
        time.sleep(2)


def _read_big(client, table: str):
    return client.get_item(TableName=table, Key={"pk": {"S": "big"}}, ConsistentRead=True,
                           ReturnConsumedCapacity="TOTAL")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An on-demand table with a one-unit read ceiling throttles repeated consistent reads of a large
    item with ThrottlingException and a TableReadMaxOnDemandThroughputExceeded reason for the table;
    lifting the ceiling serves the same read in full.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/on-demand-capacity-mode-max-throughput.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/throttling-ondemand-capacity-exceeded-mitigation.html
    """
    # A throttle has to reach the check instead of being absorbed by SDK retries.
    single = ctx.client("dynamodb", config=Config(retries={"total_max_attempts": 1}))
    ddb = ctx.client("dynamodb")

    table = ctx.unique_name("sim2real-odrcap-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        OnDemandThroughput={"MaxReadRequestUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    info = _until_active(ddb, table, ctx)
    table_arn = info["TableArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:dynamodb:{re.escape(ctx.region)}:{ctx.account}:table/{re.escape(table)}",
        table_arn,
    ), f"the table ARN has an unexpected form: {table_arn!r}"
    read_cap = info.get("OnDemandThroughput", {}).get("MaxReadRequestUnits")
    assert read_cap == 1, f"the table reports a read ceiling of {read_cap!r}, expected 1"

    # The item every read below asks for.
    single.put_item(TableName=table, Item={"pk": {"S": "big"}, "body": {"S": _PAYLOAD}})

    served = 0
    refusal = None
    for _ in range(_READ_ATTEMPTS):
        try:
            got = _read_big(single, table)
        except ClientError as exc:
            refusal = exc.response
            break
        served += 1
        assert got["Item"]["body"] == {"S": _PAYLOAD}, f"read {served} returned a different body"
        assert got["ConsumedCapacity"]["CapacityUnits"] == 93.0, (
            f"a consistent read of the large item was billed {got['ConsumedCapacity']!r}, "
            "expected 93.0 units"
        )

    assert refusal is not None, (
        f"all {_READ_ATTEMPTS} consistent reads of a ~372 KB item were served under a one-unit "
        "read ceiling"
    )
    err = refusal["Error"]
    assert (err["Code"], err["Message"]) == ("ThrottlingException", _CEILING_MESSAGE), (
        f"the over-ceiling read was refused with {(err['Code'], err['Message'])!r}"
    )
    reasons = [(r.get("reason"), r.get("resource")) for r in refusal.get("throttlingReasons", [])]
    assert reasons == [("TableReadMaxOnDemandThroughputExceeded", table_arn)], (
        f"throttlingReasons were {[r for r, _ in reasons]!r} with "
        f"{sum(1 for _, a in reasons if a == table_arn)} of {len(reasons)} naming this table"
    )

    ddb.update_table(TableName=table, OnDemandThroughput={"MaxReadRequestUnits": -1})
    lifted = _until_active(ddb, table, ctx).get("OnDemandThroughput", {}).get("MaxReadRequestUnits")
    assert lifted == -1, f"after removing the ceiling the table reports {lifted!r}, expected -1"

    # The removed ceiling may take a moment to reach the read path; retry only its throttle.
    again = None
    pause = 2.0
    for _ in range(8):
        try:
            again = _read_big(single, table)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottlingException":
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    assert again is not None, "the read was still throttled after the read ceiling was removed"
    assert again["Item"]["body"] == {"S": _PAYLOAD}, "the read after lifting returned another body"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
