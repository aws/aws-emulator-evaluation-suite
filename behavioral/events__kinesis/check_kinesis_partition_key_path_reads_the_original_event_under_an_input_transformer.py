"""kinesis-partition-key-path-reads-the-original-event-under-an-input-transformer."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-partition-key-path-reads-the-original-event-under-an-input-transformer"
GROUP = "eventing"
SERVICES = ["events", "kinesis"]

_SOURCE = "sim2real.kinesis-pkp-transform"
_DETAIL_TYPE = "order-shipped"
_TAG = {"Key": "sim2real", "Value": "kinesis-pkp-transform"}
# The template drops the field the partition key path selects, so the key can only come from
# the matched event, never from the rendered record.
_TEMPLATE = '{"order": <order>, "lines": <lines>}'
_ORDERS = (("warehouse-north", "ord-1001", 3), ("warehouse-south", "ord-2002", 7))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _trim_horizon(kinesis, stream: str) -> str:
    """An iterator at the start of the stream's only shard; shard reads can trail ACTIVE briefly."""
    for attempt in range(10):
        try:
            shard = kinesis.list_shards(StreamName=stream)["Shards"][0]["ShardId"]
            return kinesis.get_shard_iterator(StreamName=stream, ShardId=shard,
                                              ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt * 0.5, 2))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c2", "concern:eventing", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """With an input transformer on a Kinesis target, each record carries the rendered template
    while its partition key is PartitionKeyPath evaluated on the matched event, JSON-encoded.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/APIReference/API_KinesisParameters.html
    """
    ev = ctx.client("events")
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")

    stream = ctx.unique_name("sim2real-xsvc-kt-")
    kinesis.create_stream(StreamName=stream, ShardCount=1,
                          StreamModeDetails={"StreamMode": "PROVISIONED"},
                          Tags={_TAG["Key"]: _TAG["Value"]})
    ctx.on_cleanup(_teardown(
        lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
        "ResourceNotFoundException"))

    role = ctx.unique_name("sim2real-xsvc-kt-")[:64]
    role_arn = iam.create_role(RoleName=role, Tags=[_TAG], AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    deadline = time.monotonic() + 180
    while True:
        summary = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            break
        assert time.monotonic() < deadline, f"stream stayed {summary['StreamStatus']!r}"
        time.sleep(2)
    stream_arn = summary["StreamARN"]
    iam.put_role_policy(RoleName=role, PolicyName="put", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": stream_arn}],
    }))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="put"),
                             "NoSuchEntity"))

    bus = ctx.unique_name("sim2real-xsvc-kt-")
    ev.create_event_bus(Name=bus, Tags=[_TAG])
    ctx.on_cleanup(_teardown(lambda: ev.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    rule = f"{bus}-r"[:64]
    ev.put_rule(Name=rule, EventBusName=bus, State="ENABLED", Tags=[_TAG],
                EventPattern=json.dumps({"source": [_SOURCE], "detail-type": [_DETAIL_TYPE]}))
    ctx.on_cleanup(_teardown(lambda: ev.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))
    put = ev.put_targets(Rule=rule, EventBusName=bus, Targets=[{
        "Id": "shipped", "Arn": stream_arn, "RoleArn": role_arn,
        "KinesisParameters": {"PartitionKeyPath": "$.detail.site"},
        "InputTransformer": {
            "InputPathsMap": {"order": "$.detail.order", "lines": "$.detail.lines"},
            "InputTemplate": _TEMPLATE,
        },
    }])
    assert put["FailedEntryCount"] == 0, f"PutTargets refused the target: {put['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(
        lambda: ev.remove_targets(Rule=rule, EventBusName=bus, Ids=["shipped"]),
        "ResourceNotFoundException"))

    it = _trim_horizon(kinesis, stream)
    expected = {(json.dumps(site), json.dumps({"order": order, "lines": lines}, sort_keys=True))
                for site, order, lines in _ORDERS}
    seen: set[tuple[str, str]] = set()
    # A just-created role may not be assumable yet and such a delivery is dropped: resend the
    # pair, a bounded number of times, until both records have arrived.
    for _ in range(5):
        out = ev.put_events(Entries=[
            {"EventBusName": bus, "Source": _SOURCE, "DetailType": _DETAIL_TYPE,
             "Detail": json.dumps({"site": site, "order": order, "lines": lines})}
            for site, order, lines in _ORDERS])
        assert out["FailedEntryCount"] == 0, f"PutEvents refused an event: {out['Entries']!r}"
        until = time.monotonic() + 30
        while time.monotonic() < until and not expected <= seen:
            page = kinesis.get_records(ShardIterator=it, Limit=100)
            it = page["NextShardIterator"]
            for r in page["Records"]:
                data = json.loads(r["Data"])
                seen.add((r["PartitionKey"], json.dumps(data, sort_keys=True)))
            if not expected <= seen:
                time.sleep(2)
        if expected <= seen:
            break
    assert seen, "no record reached the stream"
    assert seen <= expected, (
        f"records other than the rendered template under the selected key: "
        f"{sorted(seen - expected)!r}")
    assert expected <= seen, f"missing (key, record) pairs: {sorted(expected - seen)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
