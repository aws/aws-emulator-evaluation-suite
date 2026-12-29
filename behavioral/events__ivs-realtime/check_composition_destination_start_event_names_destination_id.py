"""composition-destination-start-event-names-destination-id."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "composition-destination-start-event-names-destination-id"
GROUP = "eventing"
SERVICES = ["events", "ivs-realtime"]

_CLIP_S = 150
_TERMINAL = {"STOPPED", "FAILED"}
_DESTINATION_ID = r"[a-zA-Z0-9]+"


def _teardown(undo, *not_found: str):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _shaped(value, form: str, label: str) -> str:
    """Fail unless a value read from a response matches its documented form in full."""
    assert isinstance(value, str) and re.fullmatch(form, value), (
        f"{label} of {len(value) if isinstance(value, str) else type(value).__name__} chars does not match {form!r}"
    )
    return value


def _in_account(ctx, service: str, resource: str) -> str:
    return rf"arn:aws[a-z-]*:{service}:{re.escape(ctx.region)}:{re.escape(ctx.account)}:{resource}"


def _until(ctx, read, ok, budget_s: float, label: str):
    left = ctx.time_left()
    end = time.monotonic() + (budget_s if left is None else max(5.0, min(budget_s, left - 60.0)))
    value = read()
    while not ok(value):
        if time.monotonic() > end:
            raise AssertionError(f"timed out waiting for {label}; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _stop_and_settle(ivs, arn: str) -> None:
    """Stop the composition unless it already ended, then wait for a terminal state."""
    if ivs.get_composition(arn=arn)["composition"]["state"] not in _TERMINAL:
        try:
            ivs.stop_composition(arn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    for _ in range(90):
        if ivs.get_composition(arn=arn)["composition"]["state"] in _TERMINAL:
            return
        time.sleep(2)
    raise AssertionError("composition did not reach a terminal state during cleanup")


def _purge_bucket(s3, bucket: str) -> None:
    for attempt in range(6):
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or attempt == 5:
                raise
            time.sleep(2 ** attempt)


def _take(sqs, url: str) -> list[dict]:
    bodies = []
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1).get("Messages", []):
        bodies.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return bodies


@tags("axis:happy-path", "cap:c4", "cap:c6", "concern:eventing", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Once a composition's S3 output starts, IVS emits Destination Start for the composition and its
    input stage whose id is the destination id GetComposition reports, the id the destination's
    recording prefix carries after the composition id.

    Reference: https://docs.aws.amazon.com/ivs/latest/RealTimeUserGuide/eventbridge.html
    """
    require_tools("ffmpeg")
    ffmpeg = shutil.which("ffmpeg")
    ivs = ctx.client("ivs-realtime")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-dststart").lower()
    # S3 refuses a LocationConstraint naming us-east-1, the default Region.
    where = {} if ctx.region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda b=bucket: _purge_bucket(s3, b))

    storage_arn = ivs.create_storage_configuration(
        name=ctx.unique_name("sim2real-xsvc-dststart"), s3={"bucketName": bucket}, tags={"sim2real": CHECK}
    )["storageConfiguration"]["arn"]
    ctx.on_cleanup(_teardown(
        lambda a=storage_arn: ivs.delete_storage_configuration(arn=a), "ResourceNotFoundException"
    ))
    _shaped(storage_arn, _in_account(ctx, "ivs", r"storage-configuration/[a-zA-Z0-9-]+"), "storage configuration ARN")
    encoder_arn = ivs.create_encoder_configuration(
        name=ctx.unique_name("sim2real-xsvc-dststart"), tags={"sim2real": CHECK}
    )["encoderConfiguration"]["arn"]
    ctx.on_cleanup(_teardown(
        lambda a=encoder_arn: ivs.delete_encoder_configuration(arn=a), "ResourceNotFoundException"
    ))
    _shaped(encoder_arn, _in_account(ctx, "ivs", r"encoder-configuration/[a-zA-Z0-9-]+"), "encoder configuration ARN")
    stage_arn = ivs.create_stage(
        name=ctx.unique_name("sim2real-xsvc-dststart"), tags={"sim2real": CHECK}
    )["stage"]["arn"]
    ctx.on_cleanup(_teardown(lambda a=stage_arn: ivs.delete_stage(arn=a), "ResourceNotFoundException"))
    _shaped(stage_arn, _in_account(ctx, "ivs", r"stage/[a-zA-Z0-9-]+"), "stage ARN")

    queue_name = ctx.unique_name("sim2real-xsvc-dststart")
    url = sqs.create_queue(
        QueueName=queue_name, Attributes={"VisibilityTimeout": "300"}, tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue"))
    _shaped(url, rf"https?://\S+/{re.escape(ctx.account)}/{re.escape(queue_name)}", "queue URL")
    queue_arn = _shaped(
        sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"],
        _in_account(ctx, "sqs", re.escape(queue_name)), "queue ARN",
    )

    own_source = f"sim2real.{ctx.unique_name('ready')}".lower()
    rule = ctx.unique_name("sim2real-xsvc-dststart")
    rule_arn = events.put_rule(
        Name=rule,
        EventPattern=json.dumps({"source": ["aws.ivs", own_source], "detail": {"stage_arn": [stage_arn]}}),
        State="ENABLED", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda r=rule: events.delete_rule(Name=r), "ResourceNotFoundException"))
    _shaped(rule_arn, _in_account(ctx, "events", rf"rule/{re.escape(rule)}"), "rule ARN")
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"}, "Action": "sqs:SendMessage",
            "Resource": queue_arn, "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    events.put_targets(Rule=rule, Targets=[{"Id": "compq", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda r=rule: events.remove_targets(Rule=r, Ids=["compq"]), "ResourceNotFoundException"))

    arrived: list[dict] = []
    sends = [0]

    def _ready() -> bool:
        if sends[0] % 5 == 0:
            events.put_events(Entries=[{
                "Source": own_source, "DetailType": "rule ready", "Detail": json.dumps({"stage_arn": stage_arn}),
            }])
        sends[0] += 1
        arrived.extend(_take(sqs, url))
        return any(e["source"] == own_source for e in arrived)

    _until(ctx, _ready, bool, 120, "our own event reaching the queue through the rule")

    ingest = ivs.create_ingest_configuration(
        name=ctx.unique_name("sim2real-xsvc-dststart"), stageArn=stage_arn, ingestProtocol="RTMPS",
        tags={"sim2real": CHECK},
    )["ingestConfiguration"]
    ingest_arn = ingest["arn"]
    ctx.on_cleanup(_teardown(
        lambda a=ingest_arn: ivs.delete_ingest_configuration(arn=a, force=True), "ResourceNotFoundException"
    ))
    _shaped(ingest_arn, _in_account(ctx, "ivs", r"ingest-configuration/[a-zA-Z0-9-]+"), "ingest configuration ARN")
    rtmps = ivs.get_stage(arn=stage_arn)["stage"]["endpoints"]["rtmps"]
    feed = subprocess.Popen(
        [
            ffmpeg, "-loglevel", "error", "-re",
            "-f", "lavfi", "-i", f"testsrc=d={_CLIP_S}:s=640x360:r=30,format=yuv420p",
            "-f", "lavfi", "-i", f"sine=f=440:d={_CLIP_S}",
            "-c:v", "libx264", "-profile:v", "baseline", "-bf", "0", "-g", "60", "-b:v", "800k",
            "-preset", "veryfast", "-tune", "zerolatency",
            "-c:a", "aac", "-ar", "48000", "-ac", "2", "-b:a", "96k",
            "-f", "flv", f"{ctx.endpoint_url(rtmps)}{ingest['streamKey']}",
        ],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    ctx.on_cleanup(lambda p=feed: p.kill() if p.poll() is None else None)
    _until(
        ctx, lambda: ivs.get_ingest_configuration(arn=ingest_arn)["ingestConfiguration"]["state"],
        lambda s: s == "ACTIVE", 60, "the ingest configuration going ACTIVE",
    )

    composition = ivs.start_composition(
        stageArn=stage_arn,
        destinations=[{"s3": {"storageConfigurationArn": storage_arn, "encoderConfigurationArns": [encoder_arn]}}],
        tags={"sim2real": CHECK},
    )["composition"]
    comp_arn = composition["arn"]
    ctx.on_cleanup(_teardown(lambda a=comp_arn: _stop_and_settle(ivs, a), "ResourceNotFoundException"))
    _shaped(comp_arn, _in_account(ctx, "ivs", r"composition/[a-zA-Z0-9-]+"), "composition ARN")
    comp_id = comp_arn.rsplit("/", 1)[1]

    def _destination_starts() -> list[dict]:
        arrived.extend(_take(sqs, url))
        return [
            e for e in arrived
            if e["source"] == "aws.ivs" and e["detail-type"] == "IVS Composition State Change"
            and e["detail"].get("event_name") == "Destination Start"
        ]

    started = _until(ctx, _destination_starts, bool, 240, "a Destination Start event for the composition")
    for event in started:
        assert event["resources"] == [comp_arn], f"Destination Start named resources {event['resources']!r}"
        assert event["detail"]["stage_arn"] == stage_arn, (
            f"Destination Start named stage {event['detail']['stage_arn']!r}"
        )
        assert (event["account"], event["region"]) == (ctx.account, ctx.region), (
            "Destination Start came from another account or Region"
        )
        _shaped(event["detail"]["id"], _DESTINATION_ID, "Destination Start id")

    described = _until(
        ctx, lambda: ivs.get_composition(arn=comp_arn)["composition"],
        lambda c: bool(c["destinations"]) and all(d.get("startTime") for d in c["destinations"]), 60,
        "GetComposition reporting the destination's startTime",
    )
    assert described["stageArn"] == stage_arn, f"composition reads stage {described['stageArn']!r}"
    assert len(described["destinations"]) == 1, f"{len(described['destinations'])} destinations for one requested"
    dest = described["destinations"][0]
    dest_id = _shaped(dest["id"], _DESTINATION_ID, "GetComposition destination id")
    assert dest["configuration"]["s3"]["storageConfigurationArn"] == storage_arn, (
        "the started destination is not the S3 output requested"
    )
    # The S3 destination records under <id>/<composition id>/<destination id>/composite.
    parts = dest["detail"]["s3"]["recordingPrefix"].split("/")
    assert len(parts) == 4 and re.fullmatch(r"[a-zA-Z0-9]+", parts[0]) and parts[1:] == [comp_id, dest_id, "composite"], (
        f"recording prefix segments: {len(parts)} of them; composition id second: {parts[1:2] == [comp_id]}, "
        f"destination id third: {parts[2:3] == [dest_id]}, last {parts[-1]!r}"
    )
    started_ids = {e["detail"]["id"] for e in started}
    assert started_ids == {dest_id}, (
        f"{len(started_ids)} Destination Start id(s), {int(dest_id in started_ids)} of them the composition's "
        "destination id"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
