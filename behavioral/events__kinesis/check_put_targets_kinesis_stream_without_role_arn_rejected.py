"""put-targets-kinesis-stream-without-role-arn-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-targets-kinesis-stream-without-role-arn-rejected"
GROUP = "rejection"
SERVICES = ["events", "kinesis"]

TARGET_ID = "stream-sink"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _expect_refusal(what: str, got: tuple[str, str], want: tuple[str, str]) -> None:
    """Assert the refusal's ``(code, message)``, run values already masked, equals ``want``."""
    assert got == want, f"{what} answered {got!r}, expected {want!r}"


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


def _targets(events, rule: str, bus: str) -> list[dict]:
    targets, token = [], None
    while True:
        kwargs = {"Rule": rule, "EventBusName": bus}
        if token:
            kwargs["NextToken"] = token
        page = events.list_targets_by_rule(**kwargs)
        targets += page["Targets"]
        token = page.get("NextToken")
        if not token:
            return targets


def _await_record(kinesis, stream: str, marker: str, budget_s: float = 240.0) -> dict:
    """The first record on the single shard whose envelope carries ``marker`` in its detail."""
    shard = kinesis.describe_stream(StreamName=stream)["StreamDescription"]["Shards"][0]["ShardId"]
    iterator = kinesis.get_shard_iterator(
        StreamName=stream, ShardId=shard, ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    deadline = time.monotonic() + budget_s
    seen = []
    while True:
        batch = kinesis.get_records(ShardIterator=iterator, Limit=100)
        for record in batch["Records"]:
            envelope = json.loads(record["Data"])
            seen.append(envelope.get("detail"))
            if envelope.get("detail", {}).get("marker") == marker:
                return envelope
        iterator = batch["NextShardIterator"]
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no record carrying the sent marker reached the stream in {budget_s} s; "
                f"details seen: {seen!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:eventing",
      "concern:data-plane", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A rule target on a Kinesis stream with no RoleArn is refused and not stored; the identical
    target with a role is stored and puts the matched event's envelope onto the stream.
    """
    kinesis = ctx.client("kinesis")
    events = ctx.client("events")
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-xsvc-evkin-")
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

    target = {"Id": TARGET_ID, "Arn": stream_arn}
    code, message = _refusal(
        lambda: events.put_targets(Rule=base, EventBusName=base, Targets=[target]))
    # Masking the rule name and stream ARN keeps them graded: a message lacking either differs.
    masked = message.replace(stream_arn, "<target>").replace(base, "<rule>")
    _expect_refusal("PutTargets without RoleArn", (code, masked), (
        "ValidationException",
        "Rule <rule> does not have RoleArn assigned to invoke target <target>."))
    stored = _targets(events, base, base)
    assert stored == [], f"the refused target was stored anyway: {stored!r}"

    accepted = events.put_targets(
        Rule=base, EventBusName=base, Targets=[{**target, "RoleArn": role_arn}])
    ctx.on_cleanup(_teardown(
        lambda: events.remove_targets(Rule=base, EventBusName=base, Ids=[TARGET_ID]),
        "ResourceNotFoundException"))
    assert accepted["FailedEntryCount"] == 0, (
        f"the target with a role failed: {accepted.get('FailedEntries')!r}")
    stored = [(t["Id"], t["Arn"], t.get("RoleArn")) for t in _targets(events, base, base)]
    assert stored == [(TARGET_ID, stream_arn, role_arn)], (
        f"ListTargetsByRule shows {len(stored)} target(s) {[s[0] for s in stored]!r}, expected "
        f"exactly {TARGET_ID!r} with the stream and the role")

    marker = ctx.unique_name("m-")
    # fixed-wait: a new role and its policy expose no readiness signal, and an event sent before
    # they propagate is held back by the bus's retry backoff for minutes.
    time.sleep(15)
    sent = events.put_events(Entries=[{
        "EventBusName": base, "Source": source, "DetailType": "order.placed",
        "Detail": json.dumps({"marker": marker, "qty": 2})}])
    assert sent["FailedEntryCount"] == 0, f"PutEvents failed: {sent['Entries']!r}"
    envelope = _await_record(kinesis, base, marker)
    shape = (envelope.get("source"), envelope.get("detail-type"), envelope.get("detail"),
             envelope.get("id"))
    expected = (source, "order.placed", {"marker": marker, "qty": 2}, sent["Entries"][0]["EventId"])
    assert shape == expected, (
        f"the record's (source, detail-type, detail, id) is {shape!r}, expected {expected!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
