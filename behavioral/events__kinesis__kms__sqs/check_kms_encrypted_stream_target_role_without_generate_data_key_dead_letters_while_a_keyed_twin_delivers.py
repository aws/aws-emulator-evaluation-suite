"""kms-encrypted-stream-target-role-without-generate-data-key-dead-letters-while-a-keyed-twin-delivers."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = ("kms-encrypted-stream-target-role-without-generate-data-key-dead-letters-while-a-keyed"
         "-twin-delivers")
GROUP = "eventing"
SERVICES = ["events", "kinesis", "kms", "sqs"]

_SOURCE = "sim2real.kinesis-sse-role"
_DETAIL_TYPE = "sse-role-probe"
_TAG = {"Key": "sim2real", "Value": "kinesis-sse-role"}
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
# Codes EventBridge reports while a just-created role is not yet usable; a send that meets one
# is repeated, never graded. So is one whose dead letter is denied kinesis:PutRecord, which the
# role holds once its new inline policy takes effect.
_PROPAGATION_CODES = {"FAILED_TO_ASSUME_ROLE", "TRANSIENT_ASSUME_ROLE"}
_PUT_DENIED = "kinesis:PutRecord"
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


def _stream_status(kinesis, stream: str, encryption: str) -> dict:
    """The stream summary once it is ACTIVE with the wanted encryption type, polled to a bound."""
    deadline = time.monotonic() + 180
    while True:
        s = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
        if s["StreamStatus"] == "ACTIVE" and s.get("EncryptionType", "NONE") == encryption:
            return s
        assert time.monotonic() < deadline, (
            f"stream stayed {s['StreamStatus']!r} with encryption {s.get('EncryptionType')!r}")
        time.sleep(2)


def _delete_stream(kinesis, stream: str) -> None:
    """Delete the stream and wait until it is gone, so its key outlives every use of it."""
    kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True)
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _role(ctx, iam, label: str, statements: list[dict]) -> str:
    name = ctx.unique_name(f"sim2real-xsvc-kk-{label}-")[:64]
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_TRUST, Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="producer", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="producer"), "NoSuchEntity"))
    return arn


def _attr(msg: dict, key: str):
    entry = msg.get("MessageAttributes", {}).get(key)
    return None if entry is None else entry.get("StringValue")


def _schedule_key_deletion_checked(kms, **kwargs) -> None:
    """ScheduleKeyDeletion; its invalid-state refusal counts as done only for a key DescribeKey
    reads as pending deletion, and any other state, or a failed read, raises the refusal."""
    try:
        kms.schedule_key_deletion(**kwargs)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "KMSInvalidStateException":
            raise
        try:
            state = kms.describe_key(KeyId=kwargs["KeyId"])["KeyMetadata"]["KeyState"]
        except Exception:
            raise exc
        if state not in ("PendingDeletion", "PendingReplicaDeletion"):
            raise


@tags("axis:negative-delivery", "cap:c7", "concern:eventing", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """On a stream encrypted with a customer key, a target role allowed kinesis:PutRecord but not
    kms:GenerateDataKey writes nothing and dead-letters as NO_PERMISSIONS, while a twin role
    holding both writes the event.
    """
    ev = ctx.client("events")
    kinesis = ctx.client("kinesis")
    kms = ctx.client("kms")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")

    key = kms.create_key(Description="sim2real-xsvc-kk stream key",
                         Tags=[{"TagKey": _TAG["Key"], "TagValue": _TAG["Value"]}])["KeyMetadata"]
    key_arn, key_id = key["Arn"], key["KeyId"]
    ctx.on_cleanup(_teardown(
        lambda: _schedule_key_deletion_checked(kms, KeyId=key_arn, PendingWindowInDays=7),
        "NotFoundException"))

    stream = ctx.unique_name("sim2real-xsvc-kk-")
    kinesis.create_stream(StreamName=stream, ShardCount=1,
                          StreamModeDetails={"StreamMode": "PROVISIONED"},
                          Tags={_TAG["Key"]: _TAG["Value"]})
    ctx.on_cleanup(_teardown(lambda: _delete_stream(kinesis, stream),
                             "ResourceNotFoundException"))
    _stream_status(kinesis, stream, "NONE")
    kinesis.start_stream_encryption(StreamName=stream, EncryptionType="KMS", KeyId=key_arn)
    summary = _stream_status(kinesis, stream, "KMS")
    assert summary.get("KeyId") in (key_arn, key_id), (
        "the encrypted stream does not name the customer key by its ARN or id")
    stream_arn = summary["StreamARN"]

    put_stmt = {"Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": stream_arn}
    key_stmt = {"Effect": "Allow", "Action": "kms:GenerateDataKey", "Resource": key_arn}
    keyed_role = _role(ctx, iam, "keyed", [put_stmt, key_stmt])
    keyless_role = _role(ctx, iam, "keyless", [put_stmt])

    bus = ctx.unique_name("sim2real-xsvc-kk-")
    ev.create_event_bus(Name=bus, Tags=[_TAG])
    ctx.on_cleanup(_teardown(lambda: ev.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    rule = f"{bus}-r"[:64]
    rule_arn = ev.put_rule(Name=rule, EventBusName=bus, State="ENABLED", Tags=[_TAG],
                           EventPattern=json.dumps({"source": [_SOURCE],
                                                    "detail-type": [_DETAIL_TYPE]}))["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: ev.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))

    dlq_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-kk-dl-")[:80],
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

    targets = [
        {"Id": label, "Arn": stream_arn, "RoleArn": role,
         "InputTransformer": {"InputPathsMap": {"eid": "$.id"},
                              "InputTemplate": '{"role": "' + label + '", "eid": <eid>}'},
         "DeadLetterConfig": {"Arn": dlq_arn},
         "RetryPolicy": {"MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 60}}
        for label, role in (("keyed", keyed_role), ("keyless", keyless_role))
    ]
    put = ev.put_targets(Rule=rule, EventBusName=bus, Targets=targets)
    assert put["FailedEntryCount"] == 0, f"PutTargets refused a target: {put['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(
        lambda: ev.remove_targets(Rule=rule, EventBusName=bus, Ids=["keyed", "keyless"]),
        "ResourceNotFoundException"))

    it = _trim_horizon(kinesis, stream)
    records: list[dict] = []
    letters: dict[str, list[dict]] = {}
    graded = None
    for _ in range(_MAX_SENDS):
        out = ev.put_events(Entries=[{"EventBusName": bus, "Source": _SOURCE,
                                      "DetailType": _DETAIL_TYPE,
                                      "Detail": json.dumps({"stream": stream})}])
        assert out["FailedEntryCount"] == 0, f"PutEvents refused the event: {out['Entries']!r}"
        eid = out["Entries"][0].get("EventId", "")
        assert _UUID.fullmatch(eid), f"PutEvents returned a non-UUID EventId: {eid!r}"
        until = time.monotonic() + 45
        while time.monotonic() < until:
            page = kinesis.get_records(ShardIterator=it, Limit=100)
            it = page["NextShardIterator"]
            records.extend(json.loads(r["Data"]) for r in page["Records"])
            for m in sqs.receive_message(QueueUrl=dlq_url, MaxNumberOfMessages=10,
                                         WaitTimeSeconds=1,
                                         MessageAttributeNames=["All"]).get("Messages", []):
                sqs.delete_message(QueueUrl=dlq_url, ReceiptHandle=m["ReceiptHandle"])
                letters.setdefault(json.loads(m["Body"]).get("eid"), []).append(m)
            if {"role": "keyed", "eid": eid} in records and letters.get(eid):
                break
            time.sleep(1)
        codes = {_attr(m, "ERROR_CODE") for m in letters.get(eid, [])}
        put_denied = any(_PUT_DENIED in (_attr(m, "ERROR_MESSAGE") or "")
                         for m in letters.get(eid, []))
        if ({"role": "keyed", "eid": eid} in records and codes
                and not codes & _PROPAGATION_CODES and not put_denied):
            graded = eid
            break
    assert graded is not None, (
        f"no send in {_MAX_SENDS} reached the stream through the keyed role and the dead-letter "
        f"queue through the keyless one past its kinesis:PutRecord grant; dead-letter codes "
        f"{ {k: [_attr(m, 'ERROR_CODE') for m in v] for k, v in letters.items()}!r}")

    mine = letters[graded]
    assert len(mine) == 1, f"expected one dead letter for the event, got {len(mine)}"
    letter = mine[0]
    assert _attr(letter, "ERROR_CODE") == "NO_PERMISSIONS", (
        f"dead letter ERROR_CODE was {_attr(letter, 'ERROR_CODE')!r}, expected 'NO_PERMISSIONS'")
    assert (_attr(letter, "RULE_ARN"), _attr(letter, "TARGET_ARN")) == (rule_arn, stream_arn), (
        "the dead letter does not name this rule and stream")
    message = _attr(letter, "ERROR_MESSAGE") or ""
    assert "kms:GenerateDataKey" in message, (
        f"the dead letter's ERROR_MESSAGE does not name the denied kms:GenerateDataKey action "
        f"(length {len(message)}, names the key: {key_id in message})")
    assert json.loads(letter["Body"]) == {"role": "keyless", "eid": graded}, (
        f"the dead letter is not the keyless target's rendered input: {letter['Body']!r}")
    leaked = [r for r in records if r.get("role") == "keyless"]
    assert leaked == [], f"{len(leaked)} record(s) reached the stream through the keyless role"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
