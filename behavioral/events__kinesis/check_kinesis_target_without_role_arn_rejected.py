"""kinesis-target-without-role-arn-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-target-without-role-arn-rejected"
GROUP = "eventing"
SERVICES = ["events", "kinesis"]

_SOURCE = "sim2real.kinesis-role-required"
_DETAIL_TYPE = "role-required-probe"
_TAG = {"Key": "sim2real", "Value": "kinesis-role-required"}
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:eventing",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """PutTargets refuses a Kinesis stream target that carries no RoleArn and adds nothing,
    while the same target with an invoke role is accepted and writes the event to the stream.
    """
    ev = ctx.client("events")
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")

    stream = ctx.unique_name("sim2real-xsvc-kr-")
    kinesis.create_stream(StreamName=stream, ShardCount=1,
                          StreamModeDetails={"StreamMode": "PROVISIONED"},
                          Tags={_TAG["Key"]: _TAG["Value"]})
    ctx.on_cleanup(_teardown(
        lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
        "ResourceNotFoundException"))

    bus = ctx.unique_name("sim2real-xsvc-kr-")
    ev.create_event_bus(Name=bus, Tags=[_TAG])
    ctx.on_cleanup(_teardown(lambda: ev.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    rule = f"{bus}-r"[:64]
    ev.put_rule(Name=rule, EventBusName=bus, State="ENABLED", Tags=[_TAG],
                EventPattern=json.dumps({"source": [_SOURCE], "detail-type": [_DETAIL_TYPE]}))
    ctx.on_cleanup(_teardown(lambda: ev.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))

    deadline = time.monotonic() + 180
    while True:
        summary = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            break
        assert time.monotonic() < deadline, f"stream stayed {summary['StreamStatus']!r}"
        time.sleep(2)
    stream_arn = summary["StreamARN"]

    bare = {"Id": "bare", "Arn": stream_arn}
    code, message = _refusal(lambda: ev.put_targets(Rule=rule, EventBusName=bus, Targets=[bare]))
    # The message names this rule and this stream; both are replaced so the text graded is stable.
    got = (code, message.replace(stream_arn, "<stream-arn>").replace(rule, "<rule>"))
    assert got == ("ValidationException",
                   "Rule <rule> does not have RoleArn assigned to invoke target <stream-arn>."), (
        f"PutTargets without RoleArn answered {got[0]!r}: {got[1]!r}")
    listed = ev.list_targets_by_rule(Rule=rule, EventBusName=bus)["Targets"]
    assert listed == [], f"the refused target was added anyway: {[t['Id'] for t in listed]!r}"

    # The legal neighbour: the same target with a role EventBridge may assume to put records.
    role = ctx.unique_name("sim2real-xsvc-kr-")[:64]
    role_arn = iam.create_role(RoleName=role, Tags=[_TAG], AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="put", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": stream_arn}],
    }))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="put"),
                             "NoSuchEntity"))
    put = ev.put_targets(Rule=rule, EventBusName=bus, Targets=[{**bare, "RoleArn": role_arn}])
    assert put["FailedEntryCount"] == 0, f"the target with a role was refused: {put!r}"
    ctx.on_cleanup(_teardown(lambda: ev.remove_targets(Rule=rule, EventBusName=bus, Ids=["bare"]),
                             "ResourceNotFoundException"))
    listed = ev.list_targets_by_rule(Rule=rule, EventBusName=bus)["Targets"]
    assert [(t["Id"], t["RoleArn"]) for t in listed] == [("bare", role_arn)], (
        f"listed targets were {[t['Id'] for t in listed]!r}")

    it = _trim_horizon(kinesis, stream)
    sent: set[str] = set()
    records: list[dict] = []
    # A new role can be unassumable for a short while; such a delivery is dropped, so resend.
    for _ in range(6):
        out = ev.put_events(Entries=[{"EventBusName": bus, "Source": _SOURCE,
                                      "DetailType": _DETAIL_TYPE,
                                      "Detail": json.dumps({"stream": stream})}])
        assert out["FailedEntryCount"] == 0, f"PutEvents refused the event: {out['Entries']!r}"
        event_id = out["Entries"][0].get("EventId", "")
        assert _UUID.fullmatch(event_id), f"PutEvents returned a non-UUID EventId: {event_id!r}"
        sent.add(event_id)
        until = time.monotonic() + 30
        while not records and time.monotonic() < until:
            page = kinesis.get_records(ShardIterator=it, Limit=100)
            it = page["NextShardIterator"]
            records.extend(json.loads(r["Data"]) for r in page["Records"])
            if not records:
                time.sleep(2)
        if records:
            break
    assert records, f"no record reached the stream after {len(sent)} event(s)"
    first = records[0]
    assert first.get("id") in sent, f"the record is not one of the sent events: {first!r}"
    assert (first.get("source"), first.get("detail-type"), first.get("detail")) == (
        _SOURCE, _DETAIL_TYPE, {"stream": stream}), f"the record is not the event envelope: {first!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
