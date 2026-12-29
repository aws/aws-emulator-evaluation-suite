"""transact-write-under-on-demand-ceiling-throttled-atomically-rejected."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-write-under-on-demand-ceiling-throttled-atomically-rejected"
GROUP = "capacity"
SERVICES = ["dynamodb"]

# About 190 KB per item; a transactional write bills twice the item size, so each two-item
# transaction costs several hundred write units against a one-unit ceiling.
_PAYLOAD = "t" * 190_000
_TX_ATTEMPTS = 12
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


def _active(ddb, table: str, ctx) -> dict:
    left = ctx.time_left()
    cap = 240.0 if left is None else max(5.0, min(240.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        t = ddb.describe_table(TableName=table)["Table"]
        if t["TableStatus"] == "ACTIVE":
            return t
        if time.monotonic() > deadline:
            raise AssertionError(f"table stayed {t['TableStatus']!r} for {cap:.0f}s")
        time.sleep(2)


def _pair(table: str, n: int, body: str) -> list[dict]:
    return [
        {"Put": {"TableName": table, "Item": {"pk": {"S": f"{side}-{n:02d}"}, "body": {"S": body}}}}
        for side in ("left", "right")
    ]


def _has(ddb, table: str, key: str) -> bool:
    got = ddb.get_item(TableName=table, Key={"pk": {"S": key}}, ConsistentRead=True,
                       ProjectionExpression="pk")
    return "Item" in got


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Under a one-unit on-demand write ceiling, a TransactWriteItems of two large puts is refused
    whole with ThrottlingException and a table write-ceiling reason, storing neither put, while
    accepted ones stored both; once the ceiling is removed the identical transaction stores both.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/transaction-apis.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/on-demand-capacity-mode-max-throughput.html
    """
    # A throttle has to reach the check instead of being absorbed by SDK retries.
    single = ctx.client("dynamodb", config=Config(retries={"total_max_attempts": 1}))
    ddb = ctx.client("dynamodb")

    table = ctx.unique_name("sim2real-odtx-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        OnDemandThroughput={"MaxWriteRequestUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    table_arn = _active(ddb, table, ctx)["TableArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:dynamodb:{re.escape(ctx.region)}:{ctx.account}:table/{re.escape(table)}",
        table_arn,
    ), f"the table ARN has an unexpected form: {table_arn!r}"

    # Legal neighbour: a transaction of two tiny puts costs four units and is accepted.
    small = single.transact_write_items(TransactItems=_pair(table, 99, "x"),
                                        ReturnConsumedCapacity="TOTAL")
    billed = [c["CapacityUnits"] for c in small["ConsumedCapacity"]]
    assert billed == [4.0], f"two tiny transactional puts were billed {billed!r}, expected [4.0]"

    committed: list[int] = []
    refused_n = None
    refusal = None
    for n in range(_TX_ATTEMPTS):
        try:
            single.transact_write_items(TransactItems=_pair(table, n, _PAYLOAD))
        except ClientError as exc:
            refused_n, refusal = n, exc.response
            break
        committed.append(n)

    assert refusal is not None, (
        f"all {_TX_ATTEMPTS} transactions of two ~190 KB puts were accepted under a one-unit "
        "write ceiling"
    )
    err = refusal["Error"]
    assert (err["Code"], err["Message"]) == ("ThrottlingException", _CEILING_MESSAGE), (
        f"the over-ceiling transaction was refused with {(err['Code'], err['Message'])!r}"
    )
    cancelled = refusal.get("CancellationReasons")
    assert cancelled is None, f"the throttled transaction carried CancellationReasons {cancelled!r}"
    reasons = [(r.get("reason"), r.get("resource")) for r in refusal.get("throttlingReasons", [])]
    assert reasons == [("TableWriteMaxOnDemandThroughputExceeded", table_arn)], (
        f"throttlingReasons were {[r for r, _ in reasons]!r} with "
        f"{sum(1 for _, a in reasons if a == table_arn)} of {len(reasons)} naming this table"
    )

    half = [k for k in (f"left-{refused_n:02d}", f"right-{refused_n:02d}") if _has(ddb, table, k)]
    assert not half, f"the refused transaction stored {half!r}"
    torn = [n for n in committed
            if not (_has(ddb, table, f"left-{n:02d}") and _has(ddb, table, f"right-{n:02d}"))]
    assert not torn, f"accepted transactions {torn!r} are missing a put"

    ddb.update_table(TableName=table, OnDemandThroughput={"MaxWriteRequestUnits": -1})
    lifted = _active(ddb, table, ctx).get("OnDemandThroughput", {}).get("MaxWriteRequestUnits")
    assert lifted == -1, f"after removing the ceiling the table reports {lifted!r}, expected -1"

    # The removed ceiling may take a moment to reach the write path; retry only its throttle.
    resent = False
    pause = 2.0
    for _ in range(8):
        try:
            single.transact_write_items(TransactItems=_pair(table, refused_n, _PAYLOAD))
            resent = True
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottlingException":
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    assert resent, "the refused transaction was still throttled after the write ceiling was removed"
    stored = [k for k in (f"left-{refused_n:02d}", f"right-{refused_n:02d}") if _has(ddb, table, k)]
    assert len(stored) == 2, f"the resent transaction stored only {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
