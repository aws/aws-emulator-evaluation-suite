"""kinesis-target-unquoted-text-input-template-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-target-unquoted-text-input-template-rejected"
GROUP = "rejection"
SERVICES = ["events", "kinesis"]

TARGET_ID = "text-line"
PATHS = {"user": "$.detail.user"}


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _expect_refusal(what: str, got: tuple, want: tuple) -> None:
    """Assert the refusal's code, its message before the parser detail, and that detail's
    presence equal ``want``."""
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


def _stored(events, rule: str, bus: str) -> list[dict]:
    found, token = [], None
    while True:
        kwargs = {"Rule": rule, "EventBusName": bus}
        if token:
            kwargs["NextToken"] = token
        page = events.list_targets_by_rule(**kwargs)
        found += page["Targets"]
        token = page.get("NextToken")
        if not token:
            return found


def _first_payload(kinesis, stream: str, budget_s: float = 240.0) -> str:
    """The data of the first record on the stream's single shard."""
    shard = kinesis.describe_stream(StreamName=stream)["StreamDescription"]["Shards"][0]["ShardId"]
    iterator = kinesis.get_shard_iterator(
        StreamName=stream, ShardId=shard, ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    deadline = time.monotonic() + budget_s
    while True:
        batch = kinesis.get_records(ShardIterator=iterator, Limit=10)
        if batch["Records"]:
            return batch["Records"][0]["Data"].decode("utf-8")
        iterator = batch["NextShardIterator"]
        if time.monotonic() > deadline:
            raise AssertionError(f"no record reached the stream within {budget_s} s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:eventing",
      "concern:data-plane", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """An InputTemplate of bare text is refused for a Kinesis target and nothing is stored; the
    same text as a quoted JSON string is accepted and becomes the record data with the value filled.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-transform-target-input.html
    """
    kinesis = ctx.client("kinesis")
    events = ctx.client("events")
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-xsvc-evtext-")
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

    line = "signed in as <user> today"
    bare = {"Id": TARGET_ID, "Arn": stream_arn, "RoleArn": role_arn,
            "InputTransformer": {"InputPathsMap": PATHS, "InputTemplate": line}}
    code, message = _refusal(
        lambda: events.put_targets(Rule=base, EventBusName=base, Targets=[bare]))
    # The bracketed parser detail after " : [" is not graded; the refusal before it is, exactly.
    head, _, detail = message.partition(" : [")
    _expect_refusal("PutTargets with a bare-text template", (code, head, bool(detail)), (
        "ValidationException", f"Invalid InputTemplate for target {TARGET_ID}", True))
    left = _stored(events, base, base)
    assert left == [], f"the refused target was stored anyway: {left!r}"

    quoted = {**bare, "InputTransformer": {"InputPathsMap": PATHS, "InputTemplate": f'"{line}"'}}
    accepted = events.put_targets(Rule=base, EventBusName=base, Targets=[quoted])
    ctx.on_cleanup(_teardown(
        lambda: events.remove_targets(Rule=base, EventBusName=base, Ids=[TARGET_ID]),
        "ResourceNotFoundException"))
    assert accepted["FailedEntryCount"] == 0, (
        f"the quoted template failed: {accepted.get('FailedEntries')!r}")
    left = [t["InputTransformer"]["InputTemplate"] for t in _stored(events, base, base)]
    assert left == [f'"{line}"'], f"ListTargetsByRule shows templates {left!r}"

    user = ctx.unique_name("u-")
    # fixed-wait: a new role and its policy expose no readiness signal, and an event sent before
    # they propagate is held back by the bus's retry backoff for minutes.
    time.sleep(15)
    sent = events.put_events(Entries=[{
        "EventBusName": base, "Source": source, "DetailType": "session.started",
        "Detail": json.dumps({"user": user})}])
    assert sent["FailedEntryCount"] == 0, f"PutEvents failed: {sent['Entries']!r}"
    payload = _first_payload(kinesis, base)
    expected = '"' + line.replace("<user>", user) + '"'
    assert payload == expected, f"the record data is {payload!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
