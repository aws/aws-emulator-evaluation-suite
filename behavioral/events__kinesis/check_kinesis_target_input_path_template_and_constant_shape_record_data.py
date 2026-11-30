"""kinesis-target-input-path-template-and-constant-shape-record-data."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-target-input-path-template-and-constant-shape-record-data"
GROUP = "input-shaping"
SERVICES = ["events", "kinesis"]

CONSTANT = '{"fixed": true,  "spaced": "as written"}'


def _teardown(undo, *gone_codes: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _drop_stream(kinesis, name: str) -> None:
    kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _collect(kinesis, stream: str, wanted: set[str], budget_s: float = 240.0) -> set[str]:
    """Distinct record payloads on the single shard, read until every ``wanted`` one has arrived."""
    shard = kinesis.describe_stream(StreamName=stream)["StreamDescription"]["Shards"][0]["ShardId"]
    iterator = kinesis.get_shard_iterator(
        StreamName=stream, ShardId=shard, ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    deadline = time.monotonic() + budget_s
    seen: set[str] = set()
    while True:
        batch = kinesis.get_records(ShardIterator=iterator, Limit=100)
        seen |= {r["Data"].decode("utf-8") for r in batch["Records"]}
        iterator = batch["NextShardIterator"]
        if wanted <= seen:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget_s} s the stream holds {sorted(seen)!r}; still missing "
                f"{sorted(wanted - seen)!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:unclassified", "concern:eventing", "concern:data-plane",
      "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """Each Kinesis target's record data is what its input setting makes of one event: InputPath's
    compact JSON subtree, the InputTransformer template with JSON-quoted values, or Input verbatim.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-transform-target-input.html
    """
    kinesis = ctx.client("kinesis")
    events = ctx.client("events")
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-xsvc-evshape-")
    source = f"sim2real.{base}"

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "events.amazonaws.com"}}]}
    role_arn = iam.create_role(
        RoleName=base, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=base), "NoSuchEntity"))

    kinesis.create_stream(StreamName=base, ShardCount=1)
    ctx.on_cleanup(_teardown(lambda: _drop_stream(kinesis, base), "ResourceNotFoundException"))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=base, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    kinesis.add_tags_to_stream(StreamName=base, Tags={"sim2real": CHECK})
    stream_arn = kinesis.describe_stream_summary(
        StreamName=base)["StreamDescriptionSummary"]["StreamARN"]

    iam.put_role_policy(RoleName=base, PolicyName="put-record", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": stream_arn}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=base, PolicyName="put-record"), "NoSuchEntity"))

    events.create_event_bus(Name=base, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=base),
                             "ResourceNotFoundException"))
    events.put_rule(Name=base, EventBusName=base, EventPattern=json.dumps({"source": [source]}),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=base, EventBusName=base),
                             "ResourceNotFoundException"))

    template = '{"customer": <cust>, "units": <units>, "kind": "summary"}'
    targets = [
        {"Id": "subtree", "Arn": stream_arn, "RoleArn": role_arn, "InputPath": "$.detail.items"},
        {"Id": "template", "Arn": stream_arn, "RoleArn": role_arn, "InputTransformer": {
            "InputPathsMap": {"cust": "$.detail.customer", "units": "$.detail.units"},
            "InputTemplate": template}},
        {"Id": "constant", "Arn": stream_arn, "RoleArn": role_arn, "Input": CONSTANT},
    ]
    put = events.put_targets(Rule=base, EventBusName=base, Targets=targets)
    ctx.on_cleanup(_teardown(
        lambda: events.remove_targets(Rule=base, EventBusName=base,
                                      Ids=["subtree", "template", "constant"]),
        "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"PutTargets failed entries: {put['FailedEntries']!r}"

    customer = ctx.unique_name("cust-")
    items = [{"sku": customer[-6:], "qty": 4}, {"sku": "b", "qty": 1}]
    detail = {"customer": customer, "units": 5, "items": items}
    # fixed-wait: a new role and its policy expose no readiness signal, and an event sent before
    # they propagate is held back by the bus's retry backoff for minutes.
    time.sleep(15)
    sent = events.put_events(Entries=[{
        "EventBusName": base, "Source": source, "DetailType": "basket.closed",
        "Detail": json.dumps(detail, indent=2)}])
    assert sent["FailedEntryCount"] == 0, f"PutEvents failed: {sent['Entries']!r}"

    wanted = {
        json.dumps(items, separators=(",", ":")),
        template.replace("<cust>", json.dumps(customer)).replace("<units>", "5"),
        CONSTANT,
    }
    seen = _collect(kinesis, base, wanted)
    assert seen == wanted, (
        f"record payloads {sorted(seen)!r} differ from the three shaped inputs {sorted(wanted)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
