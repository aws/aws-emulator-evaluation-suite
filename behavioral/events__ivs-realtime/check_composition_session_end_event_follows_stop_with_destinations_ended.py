"""composition-session-end-event-follows-stop-with-destinations-ended."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "composition-session-end-event-follows-stop-with-destinations-ended"
GROUP = "eventing"
SERVICES = ["events", "ivs-realtime"]

_CLIP_S = 150
_ENDED = {"STOPPED", "FAILED"}
_DEST_ID = r"[a-zA-Z0-9]+"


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


def _matches(value, form: str, label: str) -> str:
    """A captured value must match the form AWS documents for it, in full."""
    assert isinstance(value, str) and re.fullmatch(form, value), (
        f"{label} ({len(value) if isinstance(value, str) else type(value).__name__} chars) is not of the form {form!r}"
    )
    return value


def _owned(ctx, service: str, resource: str) -> str:
    return rf"arn:aws[a-z-]*:{service}:{re.escape(ctx.region)}:{re.escape(ctx.account)}:{resource}"


def _poll(ctx, read, done, budget_s: float, label: str):
    left = ctx.time_left()
    limit = time.monotonic() + (budget_s if left is None else max(5.0, min(budget_s, left - 60.0)))
    value = read()
    while not done(value):
        if time.monotonic() > limit:
            raise AssertionError(f"gave up waiting for {label}; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _end_composition(ivs, arn: str) -> None:
    """Ask a still-running composition to stop, then wait until it has ended."""
    if ivs.get_composition(arn=arn)["composition"]["state"] not in _ENDED:
        try:
            ivs.stop_composition(arn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    for _ in range(90):
        if ivs.get_composition(arn=arn)["composition"]["state"] in _ENDED:
            return
        time.sleep(2)
    raise AssertionError("composition still running at the end of cleanup")


def _drop_bucket(s3, bucket: str) -> None:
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


def _collect(sqs, url: str) -> list[dict]:
    found = []
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1).get("Messages", []):
        found.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return found


@tags("axis:happy-path", "cap:c4", "cap:c6", "concern:eventing", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """StopComposition on a live composition yields Destination End events whose ids are exactly the
    composition's destination ids and a Session End naming the composition and its stage; once Session End
    is out, GetComposition reads STOPPED with every destination STOPPED and ended.

    Reference: https://docs.aws.amazon.com/ivs/latest/RealTimeUserGuide/eventbridge.html
    """
    require_tools("ffmpeg")
    ffmpeg = shutil.which("ffmpeg")
    ivs = ctx.client("ivs-realtime")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-sessend").lower()
    # S3 refuses a LocationConstraint naming us-east-1, the default Region.
    located = {} if ctx.region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **located)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))

    storage_arn = ivs.create_storage_configuration(
        name=ctx.unique_name("sim2real-xsvc-sessend"), s3={"bucketName": bucket}, tags={"sim2real": CHECK}
    )["storageConfiguration"]["arn"]
    ctx.on_cleanup(_teardown(
        lambda a=storage_arn: ivs.delete_storage_configuration(arn=a), "ResourceNotFoundException"
    ))
    _matches(storage_arn, _owned(ctx, "ivs", r"storage-configuration/[a-zA-Z0-9-]+"), "storage configuration ARN")
    encoder_arn = ivs.create_encoder_configuration(
        name=ctx.unique_name("sim2real-xsvc-sessend"), tags={"sim2real": CHECK}
    )["encoderConfiguration"]["arn"]
    ctx.on_cleanup(_teardown(
        lambda a=encoder_arn: ivs.delete_encoder_configuration(arn=a), "ResourceNotFoundException"
    ))
    _matches(encoder_arn, _owned(ctx, "ivs", r"encoder-configuration/[a-zA-Z0-9-]+"), "encoder configuration ARN")
    stage_arn = ivs.create_stage(
        name=ctx.unique_name("sim2real-xsvc-sessend"), tags={"sim2real": CHECK}
    )["stage"]["arn"]
    ctx.on_cleanup(_teardown(lambda a=stage_arn: ivs.delete_stage(arn=a), "ResourceNotFoundException"))
    _matches(stage_arn, _owned(ctx, "ivs", r"stage/[a-zA-Z0-9-]+"), "stage ARN")

    queue_name = ctx.unique_name("sim2real-xsvc-sessend")
    url = sqs.create_queue(
        QueueName=queue_name, Attributes={"VisibilityTimeout": "300"}, tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue"))
    _matches(url, rf"https?://\S+/{re.escape(ctx.account)}/{re.escape(queue_name)}", "queue URL")
    queue_arn = _matches(
        sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"],
        _owned(ctx, "sqs", re.escape(queue_name)), "queue ARN",
    )

    marker_source = f"sim2real.{ctx.unique_name('mark')}".lower()
    rule = ctx.unique_name("sim2real-xsvc-sessend")
    rule_arn = events.put_rule(
        Name=rule,
        EventPattern=json.dumps({"source": ["aws.ivs", marker_source], "detail": {"stage_arn": [stage_arn]}}),
        State="ENABLED", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda r=rule: events.delete_rule(Name=r), "ResourceNotFoundException"))
    _matches(rule_arn, _owned(ctx, "events", rf"rule/{re.escape(rule)}"), "rule ARN")
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"}, "Action": "sqs:SendMessage",
            "Resource": queue_arn, "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    events.put_targets(Rule=rule, Targets=[{"Id": "endq", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda r=rule: events.remove_targets(Rule=r, Ids=["endq"]), "ResourceNotFoundException"))

    seen: list[dict] = []
    rounds = [0]

    def _marker_back() -> bool:
        if rounds[0] % 5 == 0:
            events.put_events(Entries=[{
                "Source": marker_source, "DetailType": "rule marker", "Detail": json.dumps({"stage_arn": stage_arn}),
            }])
        rounds[0] += 1
        seen.extend(_collect(sqs, url))
        return any(e["source"] == marker_source for e in seen)

    _poll(ctx, _marker_back, bool, 120, "our own event reaching the queue through the rule")

    ingest = ivs.create_ingest_configuration(
        name=ctx.unique_name("sim2real-xsvc-sessend"), stageArn=stage_arn, ingestProtocol="RTMPS",
        tags={"sim2real": CHECK},
    )["ingestConfiguration"]
    ingest_arn = ingest["arn"]
    ctx.on_cleanup(_teardown(
        lambda a=ingest_arn: ivs.delete_ingest_configuration(arn=a, force=True), "ResourceNotFoundException"
    ))
    _matches(ingest_arn, _owned(ctx, "ivs", r"ingest-configuration/[a-zA-Z0-9-]+"), "ingest configuration ARN")
    rtmps = ivs.get_stage(arn=stage_arn)["stage"]["endpoints"]["rtmps"]
    source = subprocess.Popen(
        [
            ffmpeg, "-loglevel", "error", "-re",
            "-f", "lavfi", "-i", f"smptebars=d={_CLIP_S}:s=640x360:r=30,format=yuv420p",
            "-f", "lavfi", "-i", f"sine=f=660:d={_CLIP_S}",
            "-c:v", "libx264", "-profile:v", "baseline", "-bf", "0", "-g", "60", "-b:v", "800k",
            "-preset", "veryfast", "-tune", "zerolatency",
            "-c:a", "aac", "-ar", "48000", "-ac", "2", "-b:a", "96k",
            "-f", "flv", f"{ctx.endpoint_url(rtmps)}{ingest['streamKey']}",
        ],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    ctx.on_cleanup(lambda p=source: p.kill() if p.poll() is None else None)
    _poll(
        ctx, lambda: ivs.get_ingest_configuration(arn=ingest_arn)["ingestConfiguration"]["state"],
        lambda s: s == "ACTIVE", 60, "the ingest configuration going ACTIVE",
    )

    comp_arn = ivs.start_composition(
        stageArn=stage_arn,
        destinations=[{"s3": {"storageConfigurationArn": storage_arn, "encoderConfigurationArns": [encoder_arn]}}],
        tags={"sim2real": CHECK},
    )["composition"]["arn"]
    ctx.on_cleanup(_teardown(lambda a=comp_arn: _end_composition(ivs, a), "ResourceNotFoundException"))
    _matches(comp_arn, _owned(ctx, "ivs", r"composition/[a-zA-Z0-9-]+"), "composition ARN")
    comp_id = comp_arn.rsplit("/", 1)[1]

    def _composition_events() -> list[dict]:
        seen.extend(_collect(sqs, url))
        return [
            e for e in seen
            if e["source"] == "aws.ivs" and e["detail-type"] == "IVS Composition State Change"
        ]

    def _ids(evs: list[dict], name: str) -> set:
        return {e["detail"].get("id") for e in evs if e["detail"]["event_name"] == name}

    _poll(ctx, _composition_events, lambda evs: bool(_ids(evs, "Destination Start")), 240,
          "the composition's output starting")
    ivs.stop_composition(arn=comp_arn)

    got = _poll(
        ctx, _composition_events,
        lambda evs: bool(_ids(evs, "Destination End")) and bool(_ids(evs, "Session End")), 300,
        "Destination End and Session End after the stop",
    )
    names = {e["detail"]["event_name"] for e in got}
    assert "Session Failure" not in names, "a stopped composition reported Session Failure"
    for event in got:
        name = event["detail"]["event_name"]
        assert event["resources"] == [comp_arn], f"{name} named resources {event['resources']!r}"
        assert event["detail"]["stage_arn"] == stage_arn, f"{name} named stage {event['detail']['stage_arn']!r}"
        assert (event["account"], event["region"]) == (ctx.account, ctx.region), (
            f"{name} came from another account or Region"
        )
        if name.startswith("Destination "):
            _matches(event["detail"]["id"], _DEST_ID, f"{name} id")

    # Session End is sent once the session and its resources are gone; the composition reads as ended.
    ended = _poll(ctx, lambda: ivs.get_composition(arn=comp_arn)["composition"],
                  lambda c: c["state"] in _ENDED, 120, "GetComposition reading an ended state")
    assert ended["state"] == "STOPPED", f"the stopped composition reads {ended['state']!r}"
    assert ended.get("endTime"), f"the stopped composition has no endTime: {ended!r}"
    states = [(d["state"], bool(d.get("endTime"))) for d in ended["destinations"]]
    assert states == [("STOPPED", True)], f"destinations (state, has endTime) after Session End: {states!r}"
    dest_ids = set()
    for dest in ended["destinations"]:
        dest_id = _matches(dest["id"], _DEST_ID, "GetComposition destination id")
        # The S3 destination records under <id>/<composition id>/<destination id>/composite.
        parts = dest["detail"]["s3"]["recordingPrefix"].split("/")
        assert len(parts) == 4 and re.fullmatch(r"[a-zA-Z0-9]+", parts[0]) and parts[1:] == [comp_id, dest_id, "composite"], (
            f"recording prefix segments: {len(parts)} of them; composition id second: {parts[1:2] == [comp_id]}, "
            f"destination id third: {parts[2:3] == [dest_id]}, last {parts[-1]!r}"
        )
        dest_ids.add(dest_id)
    assert _ids(got, "Destination End") == dest_ids, (
        f"{len(_ids(got, 'Destination End'))} Destination End id(s) are not the composition's "
        f"{len(dest_ids)} destination ids ({len(_ids(got, 'Destination End') & dest_ids)} in common)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
