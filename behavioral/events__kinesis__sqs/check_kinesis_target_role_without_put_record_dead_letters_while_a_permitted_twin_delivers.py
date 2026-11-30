"""kinesis-target-role-without-put-record-dead-letters-while-a-permitted-twin-delivers."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-target-role-without-put-record-dead-letters-while-a-permitted-twin-delivers"
GROUP = "eventing"
SERVICES = ["events", "kinesis", "sqs"]

_SOURCE = "sim2real.kinesis-role-scope"
_DETAIL_TYPE = "role-scope-probe"
_TAG = {"Key": "sim2real", "Value": "kinesis-role-scope"}
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
# Codes EventBridge reports while a just-created role is not yet assumable; a send that meets
# one is repeated, never graded.
_PROPAGATION_CODES = {"FAILED_TO_ASSUME_ROLE", "TRANSIENT_ASSUME_ROLE"}
_MAX_SENDS = 4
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


def _until(read, ok, budget_s: float, what: str):
    """Poll ``read()`` until ``ok`` holds for its value; raise naming the last value otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _make_role(ctx, iam, label: str, actions: list[str], stream_arn: str) -> str:
    """A role EventBridge may assume, allowed exactly ``actions`` on the stream."""
    name = ctx.unique_name(f"sim2real-xsvc-ks-{label}-")[:64]
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_TRUST, Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="stream-access", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": stream_arn}],
    }))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="stream-access"),
        "NoSuchEntity"))
    return arn


def _stream_records(kinesis, stream: str) -> list[dict]:
    """Every record on the stream's only shard, read from the trim horizon to the tip."""
    it = _trim_horizon(kinesis, stream)
    out: list[dict] = []
    for _ in range(20):
        page = kinesis.get_records(ShardIterator=it, Limit=1000)
        out.extend(page["Records"])
        it = page.get("NextShardIterator")
        if not it or (not page["Records"] and page.get("MillisBehindLatest", 0) == 0):
            break
    return out


def _bodies(records: list[dict]) -> list[dict]:
    return [json.loads(r["Data"]) for r in records]


def _drain(sqs, url: str) -> list[dict]:
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                              MessageAttributeNames=["All"]).get("Messages", [])
    for m in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return got


def _attr(msg: dict, key: str):
    entry = msg.get("MessageAttributes", {}).get(key)
    return None if entry is None else entry.get("StringValue")


@tags("axis:negative-delivery", "cap:c7", "concern:eventing", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Of two Kinesis targets on one rule, the one whose role lacks kinesis:PutRecord writes nothing
    and its event lands in its dead-letter queue as NO_PERMISSIONS, while its permitted twin
    writes the same event to the stream.
    """
    ev = ctx.client("events")
    kinesis = ctx.client("kinesis")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")

    stream = ctx.unique_name("sim2real-xsvc-ks-")
    kinesis.create_stream(StreamName=stream, ShardCount=1,
                          StreamModeDetails={"StreamMode": "PROVISIONED"},
                          Tags={_TAG["Key"]: _TAG["Value"]})
    ctx.on_cleanup(_teardown(
        lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
        "ResourceNotFoundException"))
    summary = _until(
        lambda: kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"],
        lambda s: s["StreamStatus"] == "ACTIVE", 180, f"stream {stream} ACTIVE")
    stream_arn = summary["StreamARN"]

    granted_role = _make_role(ctx, iam, "put", ["kinesis:PutRecord", "kinesis:PutRecords"],
                              stream_arn)
    withheld_role = _make_role(ctx, iam, "desc", ["kinesis:DescribeStreamSummary"], stream_arn)

    bus = ctx.unique_name("sim2real-xsvc-ks-")
    ev.create_event_bus(Name=bus, Tags=[_TAG])
    ctx.on_cleanup(_teardown(lambda: ev.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    rule = f"{bus}-r"[:64]
    rule_arn = ev.put_rule(Name=rule, EventBusName=bus, State="ENABLED", Tags=[_TAG],
                           EventPattern=json.dumps({"source": [_SOURCE],
                                                    "detail-type": [_DETAIL_TYPE]}))["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: ev.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))

    dlq_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-ks-dlq-")[:80],
                               tags={_TAG["Key"]: _TAG["Value"]})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=dlq_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    dlq_arn = sqs.get_queue_attributes(QueueUrl=dlq_url,
                                       AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=dlq_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": dlq_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})

    def target(label: str, role: str) -> dict:
        return {
            "Id": label, "Arn": stream_arn, "RoleArn": role,
            "InputTransformer": {
                "InputPathsMap": {"eid": "$.id"},
                "InputTemplate": '{"via": "' + label + '", "event": <eid>}',
            },
            "DeadLetterConfig": {"Arn": dlq_arn},
            "RetryPolicy": {"MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 60},
        }

    put = ev.put_targets(Rule=rule, EventBusName=bus,
                         Targets=[target("granted", granted_role),
                                  target("withheld", withheld_role)])
    assert put["FailedEntryCount"] == 0, f"PutTargets refused a target: {put['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(
        lambda: ev.remove_targets(Rule=rule, EventBusName=bus, Ids=["granted", "withheld"]),
        "ResourceNotFoundException"))

    graded = None
    dead: dict[str, list[dict]] = {}
    for _ in range(_MAX_SENDS):
        sent = ev.put_events(Entries=[{"EventBusName": bus, "Source": _SOURCE,
                                       "DetailType": _DETAIL_TYPE,
                                       "Detail": json.dumps({"probe": stream})}])
        assert sent["FailedEntryCount"] == 0, f"PutEvents refused the event: {sent['Entries']!r}"
        event_id = sent["Entries"][0].get("EventId", "")
        assert _UUID.fullmatch(event_id), f"PutEvents returned a non-UUID EventId: {event_id!r}"
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            for m in _drain(sqs, dlq_url):
                letter_body = json.loads(m["Body"])
                dead.setdefault(letter_body.get("event", letter_body.get("id")), []).append(m)
            delivered = [b for b in _bodies(_stream_records(kinesis, stream))
                         if b.get("event") == event_id and b.get("via") == "granted"]
            failures = dead.get(event_id, [])
            if failures and delivered:
                break
            time.sleep(2)
        codes = {_attr(m, "ERROR_CODE") for m in dead.get(event_id, [])}
        if delivered and dead.get(event_id) and not codes & _PROPAGATION_CODES:
            graded = event_id
            break
    assert graded is not None, (
        f"no send in {_MAX_SENDS} reached the stream through the permitted target and the "
        f"dead-letter queue through the withheld one; dead letters by event: "
        f"{ {k: [_attr(m, 'ERROR_CODE') for m in v] for k, v in dead.items()}!r}")

    letters = dead[graded]
    assert len(letters) == 1, f"expected one dead letter for the event, got {len(letters)}"
    letter = letters[0]
    assert _attr(letter, "ERROR_CODE") == "NO_PERMISSIONS", (
        f"dead letter ERROR_CODE was {_attr(letter, 'ERROR_CODE')!r}, expected 'NO_PERMISSIONS'")
    assert _attr(letter, "RULE_ARN") == rule_arn, (
        f"dead letter RULE_ARN does not name the rule (shape {_attr(letter, 'RULE_ARN')!r:.20})")
    assert _attr(letter, "TARGET_ARN") == stream_arn, (
        f"dead letter TARGET_ARN does not name the stream ({_attr(letter, 'TARGET_ARN')!r:.20})")
    # A permission failure is not retried, so no retry attributes accompany it.
    keys = set(letter.get("MessageAttributes", {}))
    assert {"ERROR_CODE", "ERROR_MESSAGE", "RULE_ARN", "TARGET_ARN"} <= keys, (
        f"dead letter attributes were {sorted(keys)!r}")
    assert not keys & {"RETRY_ATTEMPTS", "EXHAUSTED_RETRY_CONDITION"}, (
        f"a permission failure carried retry attributes: {sorted(keys)!r}")
    assert "kinesis:PutRecord" in (_attr(letter, "ERROR_MESSAGE") or ""), (
        "the dead letter's ERROR_MESSAGE does not name the denied kinesis:PutRecord action")
    body = json.loads(letter["Body"])
    assert body == {"via": "withheld", "event": graded}, (
        f"the dead letter body is not the withheld target's rendered input: {body!r}")

    # The dead letter proves EventBridge finished with the withheld target for these events.
    records = _bodies(_stream_records(kinesis, stream))
    leaked = [b for b in records if b.get("via") == "withheld"]
    assert leaked == [], f"{len(leaked)} record(s) reached the stream through the withheld role"
    assert {"via": "granted", "event": graded} in records, (
        f"the permitted target's record for the graded event is missing; via values "
        f"{sorted({str(b.get('via')) for b in records})!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
