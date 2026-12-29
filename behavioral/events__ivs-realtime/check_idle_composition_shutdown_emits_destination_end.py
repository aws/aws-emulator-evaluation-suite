"""idle-composition-shutdown-emits-destination-end."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "idle-composition-shutdown-emits-destination-end"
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
    queue = ctx.unique_name("sim2real-xsvc-compq-")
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
    rule = ctx.unique_name("sim2real-xsvc-compr-")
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


def _settled(ivs, arn: str, *, wait_s: float = 120.0) -> dict:
    """The composition once it and every destination report STOPPED, or the last read."""
    deadline = time.monotonic() + wait_s
    while True:
        comp = ivs.get_composition(arn=arn)["composition"]
        if comp["state"] == "STOPPED" and all(d["state"] == "STOPPED" for d in comp["destinations"]):
            return comp
        if time.monotonic() > deadline:
            return comp
        time.sleep(2)


def _named(evts: list, name: str) -> list:
    return [e for e in evts if e.get("detail", {}).get("event_name") == name]


@tags("axis:happy-path", "cap:c4", "concern:eventing", "plane:control")
def run(ctx) -> None:
    """A composition on a stage nobody publishes to shuts itself down: with no StopComposition call,
    EventBridge still receives Destination End for its one destination, and the composition stops.

    Reference: https://docs.aws.amazon.com/ivs/latest/RealTimeUserGuide/ssc-overview.html
    Reference: https://docs.aws.amazon.com/ivs/latest/RealTimeUserGuide/ssc-getting-started.html
    Reference: https://docs.aws.amazon.com/ivs/latest/RealTimeUserGuide/eventbridge.html
    """
    ivs = ctx.client("ivs-realtime")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-comp-").lower()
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

    composition = ivs.start_composition(
        stageArn=stage_arn,
        destinations=[{"s3": {"storageConfigurationArn": storage_arn,
                              "encoderConfigurationArns": [encoder_arn]}}],
        tags={"sim2real": CHECK},
    )["composition"]
    comp_arn = composition["arn"]
    ctx.on_cleanup(lambda a=comp_arn: _stop_and_settle(ivs, a))
    _own_arn(ctx, "composition", comp_arn)

    deadline = time.monotonic() + 90
    while True:
        current = ivs.get_composition(arn=comp_arn)["composition"]
        if current["state"] != "STARTING" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert current["state"] == "ACTIVE", f"composition never became ACTIVE: {current['state']!r}"
    destination_ids = {d["id"] for d in current["destinations"]}
    assert len(destination_ids) == 1, f"one destination was requested, got {current['destinations']!r}"

    # No participant publishes, so IVS finalizes the composition by itself after its idle window.
    seen: dict = {}
    arrived = _drain_until(sqs, url, seen, lambda evts: bool(_named(evts, "Destination End")),
                           wait_s=_cap(ctx, _EVENT_WAIT_S))
    names = sorted({e.get("detail", {}).get("event_name") for e in seen.values()})
    assert arrived, f"no Destination End arrived for the idle composition; got {names!r}"

    for evt in _named(list(seen.values()), "Destination End"):
        assert evt["source"] == "aws.ivs", evt["source"]
        assert evt["detail-type"] == _DETAIL_TYPE, evt["detail-type"]
        assert evt["account"] == ctx.account, "event account differs from the caller's account"
        assert evt["region"] == ctx.region, evt["region"]
        assert evt["resources"] == [comp_arn], (
            f"event resources name {len(evt['resources'])} ARN(s), not the composition alone")
        assert evt["detail"]["stage_arn"] == stage_arn, "event names a different stage"
        assert evt["detail"]["id"] in destination_ids, "Destination End names another destination"

    final = _settled(ivs, comp_arn, wait_s=_cap(ctx, 180.0))
    assert final["state"] == "STOPPED", f"idle composition did not stop: {final['state']!r}"
    assert final.get("endTime"), "a stopped composition carries its endTime"
    ends = [d.get("endTime") for d in final["destinations"]]
    assert [d["state"] for d in final["destinations"]] == ["STOPPED"] and all(ends), (
        f"destination after shutdown: {final['destinations']!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
