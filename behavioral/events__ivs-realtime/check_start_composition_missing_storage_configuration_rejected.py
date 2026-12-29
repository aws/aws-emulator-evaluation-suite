"""start-composition-missing-storage-configuration-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-composition-missing-storage-configuration-rejected"
GROUP = "eventing"
SERVICES = ["events", "ivs-realtime"]

_EVENT_WAIT_S = 600.0
_DETAIL_TYPE = "IVS Composition State Change"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, wanted_s: float, margin_s: float = 90.0) -> float:
    left = ctx.time_left()
    return wanted_s if left is None else max(5.0, min(wanted_s, left - margin_s))


def _own_arn(ctx, kind: str, arn: str) -> None:
    """Assert ``arn`` is an IVS ``kind`` ARN of this account and Region; called after its delete is registered."""
    form = rf"arn:aws:ivs:{re.escape(ctx.region)}:{ctx.account}:{kind}/[a-zA-Z0-9-]+"
    assert re.fullmatch(form, arn or ""), f"{kind} ARN is not of the documented form: {arn!r}"


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _wire_rule_to_queue(ctx, events, sqs, pattern: dict) -> str:
    """A rule on the default bus whose only target is a new queue; returns the queue URL."""
    queue = ctx.unique_name("sim2real-xsvc-rejq-")
    url = sqs.create_queue(
        QueueName=queue,
        Attributes={"VisibilityTimeout": "600"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(queue)}", url), (
        f"queue URL does not end in the account and the queue name sent: {url!r}")
    assert queue_arn == f"arn:aws:sqs:{ctx.region}:{ctx.account}:{queue}", (
        f"queue ARN does not name the queue created: {queue_arn!r}")
    rule = ctx.unique_name("sim2real-xsvc-rejr-")
    rule_arn = events.put_rule(
        Name=rule, EventPattern=json.dumps(pattern), State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda r=rule: events.delete_rule(Name=r), "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    put = events.put_targets(Rule=rule, Targets=[{"Id": "composition-events", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda r=rule: events.remove_targets(Rule=r, Ids=["composition-events"]),
                             "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"put_targets refused the queue: {put['FailedEntries']!r}"
    return url


def _drain_until(sqs, url: str, seen: dict, done, *, wait_s: float) -> bool:
    """Receive into ``seen`` (keyed by event id, so a redelivery is harmless) until ``done``."""
    deadline = time.monotonic() + wait_s
    while True:
        for msg in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5
        ).get("Messages", []):
            body = json.loads(msg["Body"])
            seen[body["id"]] = body
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        if done(list(seen.values())):
            return True
        if time.monotonic() >= deadline:
            return False


def _stop_and_settle(ivs, arn: str) -> None:
    """Stop the composition if it still runs, then wait for a terminal state."""
    deadline = time.monotonic() + 120
    stop_sent = False
    while True:
        try:
            state = ivs.get_composition(arn=arn)["composition"]["state"]
            if state in ("STOPPED", "FAILED"):
                return
            if not stop_sent and state == "ACTIVE":
                ivs.stop_composition(arn=arn)
                stop_sent = True
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"composition still {state!r} after stopping it")
        time.sleep(2)


def _error(fn) -> dict:
    """The error ``fn`` raises; an unexpected success raises too, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _named(evts: list, name: str) -> list:
    return [e for e in evts if e.get("detail", {}).get("event_name") == name]


@tags("axis:rejection", "cap:c4", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartComposition naming a storage configuration that does not exist is refused, creates no
    composition and sends no composition event, while the same call with a real one runs
    and later ends its destination.

    Reference: https://docs.aws.amazon.com/ivs/latest/RealTimeUserGuide/eventbridge.html
    """
    ivs = ctx.client("ivs-realtime")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-rej-").lower()
    location = {}
    if ctx.region != "us-east-1":
        location["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_bucket(s3, b), "NoSuchBucket"))

    stage_arn = ivs.create_stage(
        name=ctx.unique_name("sim2real-xsvc-stage-"), tags={"sim2real": CHECK})["stage"]["arn"]
    ctx.on_cleanup(_teardown(lambda a=stage_arn: ivs.delete_stage(arn=a), "ResourceNotFoundException"))
    _own_arn(ctx, "stage", stage_arn)
    encoder_arn = ivs.create_encoder_configuration(
        name=ctx.unique_name("sim2real-xsvc-enc-"), tags={"sim2real": CHECK},
    )["encoderConfiguration"]["arn"]
    ctx.on_cleanup(_teardown(lambda a=encoder_arn: ivs.delete_encoder_configuration(arn=a),
                             "ResourceNotFoundException"))
    _own_arn(ctx, "encoder-configuration", encoder_arn)
    storage_arn = ivs.create_storage_configuration(
        name=ctx.unique_name("sim2real-xsvc-store-"), s3={"bucketName": bucket},
        tags={"sim2real": CHECK},
    )["storageConfiguration"]["arn"]
    ctx.on_cleanup(_teardown(lambda a=storage_arn: ivs.delete_storage_configuration(arn=a),
                             "ResourceNotFoundException"))
    _own_arn(ctx, "storage-configuration", storage_arn)

    url = _wire_rule_to_queue(ctx, events, sqs, {
        "source": ["aws.ivs"],
        "detail-type": [_DETAIL_TYPE],
        "detail": {"stage_arn": [stage_arn]},
    })

    prefix, own_id = storage_arn.rsplit("/", 1)
    missing_arn = f"{prefix}/{'Z' * len(own_id)}"
    assert missing_arn != storage_arn

    def _start(storage):
        return ivs.start_composition(
            stageArn=stage_arn,
            destinations=[{"s3": {"storageConfigurationArn": storage,
                                  "encoderConfigurationArns": [encoder_arn]}}],
            tags={"sim2real": CHECK},
        )["composition"]

    err = _error(lambda: _start(missing_arn))
    assert err["Code"] == "ResourceNotFoundException", f"refused with {err!r}"
    assert err["Message"] == f"Resource: {missing_arn} not found", err["Message"]

    listed, token = [], None
    while True:
        page = ivs.list_compositions(filterByStageArn=stage_arn, **({"nextToken": token} if token else {}))
        listed += [c["arn"] for c in page["compositions"]]
        token = page.get("nextToken")
        if not token:
            break
    assert listed == [], f"the refused start left {len(listed)} composition(s) on the stage"

    # Positive control: the same request naming the real storage configuration starts and ends.
    control = _start(storage_arn)
    control_arn = control["arn"]
    ctx.on_cleanup(lambda a=control_arn: _stop_and_settle(ivs, a))
    _own_arn(ctx, "composition", control_arn)
    deadline = time.monotonic() + 90
    while True:
        state = ivs.get_composition(arn=control_arn)["composition"]["state"]
        if state != "STARTING" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert state == "ACTIVE", f"control composition never became ACTIVE: {state!r}"
    # Nobody publishes to the stage, so IVS ends the control composition by itself once idle.
    active_at = time.monotonic()

    seen: dict = {}
    arrived = _drain_until(sqs, url, seen, lambda evts: bool(_named(evts, "Destination End")),
                           wait_s=_cap(ctx, _EVENT_WAIT_S))
    assert arrived, "the control composition's Destination End never arrived"
    latency = time.monotonic() - active_at
    # Hold the queue open past the control's own delivery time for any late stray event.
    _drain_until(sqs, url, seen, lambda evts: False, wait_s=max(10.0, 3 * latency))
    strays = [e for e in seen.values() if e.get("resources") != [control_arn]]
    assert strays == [], (
        f"{len(strays)} composition event(s) arrived for something other than the control: "
        f"{sorted({e.get('detail', {}).get('event_name') for e in strays})!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
