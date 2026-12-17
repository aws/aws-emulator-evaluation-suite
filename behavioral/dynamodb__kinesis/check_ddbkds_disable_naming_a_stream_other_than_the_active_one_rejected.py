"""ddbkds-disable-naming-a-stream-other-than-the-active-one-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ddbkds-disable-naming-a-stream-other-than-the-active-one-rejected"
GROUP = "kinesis-streaming-destination"
SERVICES = ["dynamodb", "kinesis"]


def _budget_s(ctx, cap_s: float) -> float:
    """At most cap_s, and 10 s inside what the runner still allows, so a wait fails on its own."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


def _new_stream(ctx, kin, name: str) -> str:
    kin.create_stream(StreamName=name, ShardCount=1,
                      StreamModeDetails={"StreamMode": "PROVISIONED"},
                      Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
        "ResourceNotFoundException"))
    deadline = time.monotonic() + _budget_s(ctx, 180)
    while True:
        desc = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if desc["StreamStatus"] == "ACTIVE":
            return desc["StreamARN"]
        assert time.monotonic() < deadline, f"stream {name} stayed {desc['StreamStatus']!r}"
        time.sleep(2)


def _statuses(ddb, table: str) -> dict:
    dests = ddb.describe_kinesis_streaming_destination(TableName=table)[
        "KinesisDataStreamDestinations"]
    return {d["StreamArn"]: d["DestinationStatus"] for d in dests}


def _settle(ctx, ddb, table: str, arn: str, want: str) -> dict:
    deadline = time.monotonic() + _budget_s(ctx, 300)
    while True:
        now = _statuses(ddb, table)
        if now.get(arn) == want:
            return now
        assert time.monotonic() < deadline, f"the destination never reached {want}: {now!r}"
        time.sleep(2)


def _arrives(ctx, kin, arn: str, key: str) -> None:
    """Follows the one shard from TRIM_HORIZON until a change record for ``key`` arrives."""
    (shard,) = kin.list_shards(StreamARN=arn)["Shards"]
    it = kin.get_shard_iterator(StreamARN=arn, ShardId=shard["ShardId"],
                                ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    seen: list = []
    deadline = time.monotonic() + _budget_s(ctx, 120)
    while True:
        out = kin.get_records(StreamARN=arn, ShardIterator=it, Limit=100)
        seen.extend(json.loads(r["Data"])["dynamodb"]["Keys"]["pk"]["S"] for r in out["Records"])
        if key in seen:
            return
        it = out["NextShardIterator"]
        assert time.monotonic() < deadline, f"no change record for {key!r}; the shard held {seen!r}"
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:eventing", "dp:api",
      "plane:data", "plane:control")
def run(ctx) -> None:
    """Disabling a streaming destination that names a stream the table does not stream to is
    refused; the active destination stays ACTIVE, still delivers a later change record, and
    disabling it by its own stream settles to DISABLED.
    """
    ddb = ctx.client("dynamodb")
    kin = ctx.client("kinesis")
    tok = ctx.unique_name("sim2real-xsvc-ddbdis-")
    table = f"{tok}-t"

    active_arn = _new_stream(ctx, kin, f"{tok}-on")
    other_arn = _new_stream(ctx, kin, f"{tok}-off")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    ddb.enable_kinesis_streaming_destination(TableName=table, StreamArn=active_arn)
    _settle(ctx, ddb, table, active_arn, "ACTIVE")

    got = _refused(lambda: ddb.disable_kinesis_streaming_destination(
        TableName=table, StreamArn=other_arn))
    expected = (
        "Table is not in a valid state to enable Kinesis Streaming Destination: "
        "KinesisStreamingDestination must be ACTIVE to perform DISABLE operation."
    )
    assert got == ("ValidationException", expected), (
        f"Disable naming a stream the table does not stream to answered {got!r}"
    )

    after = _statuses(ddb, table)
    assert after == {active_arn: "ACTIVE"}, (
        f"after the refused Disable the table's destinations are {after!r}; only the active "
        f"stream should be listed, still ACTIVE"
    )
    ddb.put_item(TableName=table, Item={"pk": {"S": "after-refusal"}})
    _arrives(ctx, kin, active_arn, "after-refusal")

    done = ddb.disable_kinesis_streaming_destination(TableName=table, StreamArn=active_arn)
    assert (done["StreamArn"], done["DestinationStatus"]) == (active_arn, "DISABLING"), (
        f"Disable naming the active stream answered {done!r}"
    )
    final = _settle(ctx, ddb, table, active_arn, "DISABLED")
    assert other_arn not in final, f"the never-enabled stream appears as a destination: {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
