"""participant-recording-events-name-own-bucket-and-prefix."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "participant-recording-events-name-own-bucket-and-prefix"
GROUP = "eventing"
SERVICES = ["events", "ivs-realtime"]

_CLIP_S = 25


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


def _of_form(value, form: str, what: str) -> str:
    """Require a value captured from a response to match its documented form in full."""
    assert isinstance(value, str) and re.fullmatch(form, value), (
        f"{what} of {len(value) if isinstance(value, str) else type(value).__name__} chars is not of the form {form!r}"
    )
    return value


def _arn_form(ctx, service: str, resource: str) -> str:
    return rf"arn:aws[a-z-]*:{service}:{re.escape(ctx.region)}:{re.escape(ctx.account)}:{resource}"


def _wait_for(ctx, read, ready, wanted_s: float, what: str):
    left = ctx.time_left()
    stop = time.monotonic() + (wanted_s if left is None else max(5.0, min(wanted_s, left - 60.0)))
    seen = read()
    while not ready(seen):
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not happen in time; last read {seen!r}")
        time.sleep(2)
        seen = read()
    return seen


def _keys(s3, bucket: str, prefix: str = "") -> list[str]:
    found = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        found.extend(o["Key"] for o in page.get("Contents", []))
    return found


def _empty_and_delete(s3, bucket: str) -> None:
    """Delete every recorded object, then the bucket; a late write is emptied again, a bounded number of times."""
    for attempt in range(6):
        for key in _keys(s3, bucket):
            s3.delete_object(Bucket=bucket, Key=key)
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


def _pull(sqs, url: str) -> list[dict]:
    out = []
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1).get("Messages", []):
        out.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return out


@tags("axis:happy-path", "cap:c4", "cap:c6", "concern:eventing", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With individual participant recording on, a publisher yields Recording Start and Recording End
    events naming the stage's own bucket and a stage/session/participant prefix that holds the files.

    Reference: https://docs.aws.amazon.com/ivs/latest/RealTimeUserGuide/eventbridge.html
    Reference: https://docs.aws.amazon.com/ivs/latest/RealTimeUserGuide/rt-individual-participant-recording.html
    """
    require_tools("ffmpeg")
    ffmpeg = shutil.which("ffmpeg")
    ivs = ctx.client("ivs-realtime")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-iprec").lower()
    # S3 refuses a LocationConstraint naming us-east-1, the default Region.
    placement = {} if ctx.region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda b=bucket: _empty_and_delete(s3, b))

    storage_name = ctx.unique_name("sim2real-xsvc-iprec")
    storage_arn = ivs.create_storage_configuration(
        name=storage_name, s3={"bucketName": bucket}, tags={"sim2real": CHECK}
    )["storageConfiguration"]["arn"]
    ctx.on_cleanup(_teardown(
        lambda a=storage_arn: ivs.delete_storage_configuration(arn=a), "ResourceNotFoundException"
    ))
    _of_form(storage_arn, _arn_form(ctx, "ivs", r"storage-configuration/[a-zA-Z0-9-]+"), "storage configuration ARN")

    stage = ivs.create_stage(
        name=ctx.unique_name("sim2real-xsvc-iprec"),
        autoParticipantRecordingConfiguration={"storageConfigurationArn": storage_arn, "mediaTypes": ["AUDIO_VIDEO"]},
        tags={"sim2real": CHECK},
    )["stage"]
    stage_arn = stage["arn"]
    ctx.on_cleanup(_teardown(lambda a=stage_arn: ivs.delete_stage(arn=a), "ResourceNotFoundException"))
    _of_form(stage_arn, _arn_form(ctx, "ivs", r"stage/[a-zA-Z0-9-]+"), "stage ARN")
    stage_id = stage_arn.rsplit("/", 1)[1]

    queue_name = ctx.unique_name("sim2real-xsvc-iprec")
    url = sqs.create_queue(
        QueueName=queue_name, Attributes={"VisibilityTimeout": "300"}, tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue"))
    _of_form(url, rf"https?://\S+/{re.escape(ctx.account)}/{re.escape(queue_name)}", "queue URL")
    queue_arn = _of_form(
        sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"],
        _arn_form(ctx, "sqs", re.escape(queue_name)), "queue ARN",
    )

    probe_source = f"sim2real.{ctx.unique_name('probe')}".lower()
    rule = ctx.unique_name("sim2real-xsvc-iprec")
    rule_arn = events.put_rule(
        Name=rule,
        EventPattern=json.dumps({"source": ["aws.ivs", probe_source], "resources": [stage_arn]}),
        State="ENABLED", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda r=rule: events.delete_rule(Name=r), "ResourceNotFoundException"))
    _of_form(rule_arn, _arn_form(ctx, "events", rf"rule/{re.escape(rule)}"), "rule ARN")
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"}, "Action": "sqs:SendMessage",
            "Resource": queue_arn, "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    events.put_targets(Rule=rule, Targets=[{"Id": "recq", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda r=rule: events.remove_targets(Rule=r, Ids=["recq"]), "ResourceNotFoundException"))

    inbox: list[dict] = []
    tick = [0]

    def _probe_seen() -> bool:
        if tick[0] % 5 == 0:
            events.put_events(Entries=[{
                "Source": probe_source, "DetailType": "rule live", "Detail": "{}", "Resources": [stage_arn],
            }])
        tick[0] += 1
        inbox.extend(_pull(sqs, url))
        return any(e["source"] == probe_source for e in inbox)

    _wait_for(ctx, _probe_seen, bool, 120, "our own event reaching the queue through the rule")

    ingest = ivs.create_ingest_configuration(
        name=ctx.unique_name("sim2real-xsvc-iprec"), stageArn=stage_arn, ingestProtocol="RTMPS",
        tags={"sim2real": CHECK},
    )["ingestConfiguration"]
    ingest_arn = ingest["arn"]
    ctx.on_cleanup(_teardown(
        lambda a=ingest_arn: ivs.delete_ingest_configuration(arn=a, force=True), "ResourceNotFoundException"
    ))
    _of_form(ingest_arn, _arn_form(ctx, "ivs", r"ingest-configuration/[a-zA-Z0-9-]+"), "ingest configuration ARN")
    rtmps = ivs.get_stage(arn=stage_arn)["stage"]["endpoints"]["rtmps"]
    encoder = subprocess.Popen(
        [
            ffmpeg, "-loglevel", "error", "-re",
            "-f", "lavfi", "-i", f"testsrc2=d={_CLIP_S}:s=640x360:r=30,format=yuv420p",
            "-f", "lavfi", "-i", f"sine=f=550:d={_CLIP_S}",
            "-c:v", "libx264", "-profile:v", "baseline", "-bf", "0", "-g", "60", "-b:v", "700k",
            "-preset", "veryfast", "-tune", "zerolatency",
            "-c:a", "aac", "-ar", "48000", "-ac", "2", "-b:a", "96k",
            "-f", "flv", f"{ctx.endpoint_url(rtmps)}{ingest['streamKey']}",
        ],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    ctx.on_cleanup(lambda p=encoder: p.kill() if p.poll() is None else None)

    participant_id = _wait_for(
        ctx, lambda: ivs.get_ingest_configuration(arn=ingest_arn)["ingestConfiguration"],
        lambda ic: ic["state"] == "ACTIVE", 60, "the ingest configuration going ACTIVE",
    )["participantId"]
    _of_form(participant_id, r"[a-zA-Z0-9_-]{1,64}", "ingest participant id")
    session_id = _wait_for(
        ctx, lambda: ivs.get_stage(arn=stage_arn)["stage"].get("activeSessionId"), bool, 60,
        "the stage reporting an active session",
    )
    _of_form(session_id, r"st-[a-zA-Z0-9]{13}", "active stage session id")
    encoder.wait(timeout=_CLIP_S + 60)

    names = {"Recording Start", "Recording End"}

    def _recording_events() -> list[dict]:
        inbox.extend(_pull(sqs, url))
        return [
            e for e in inbox
            if e["source"] == "aws.ivs" and e["detail-type"] == "IVS Participant Recording State Change"
            and e["detail"].get("participant_id") == participant_id
        ]

    got = _wait_for(
        ctx, _recording_events, lambda evs: names <= {e["detail"]["event_name"] for e in evs}, 420,
        f"both {sorted(names)} events for the publisher",
    )
    by_name = {e["detail"]["event_name"]: e for e in got if e["detail"]["event_name"] in names}
    start, end = by_name["Recording Start"], by_name["Recording End"]
    expected_head = f"{stage_id}/{session_id}/{participant_id}/"
    for name, event in (("Recording Start", start), ("Recording End", end)):
        detail = event["detail"]
        assert event["resources"] == [stage_arn], f"{name} named resources {event['resources']!r}"
        assert detail["session_id"] == session_id, f"{name} named session {detail['session_id']!r}"
        assert detail["recording_s3_bucket_name"] == bucket, (
            f"{name} named bucket {detail['recording_s3_bucket_name']!r}, not the storage configuration's"
        )
        assert detail["recording_s3_key_prefix"].startswith(expected_head), (
            f"{name} prefix {detail['recording_s3_key_prefix']!r} does not start with {expected_head!r}"
        )
    assert start["detail"]["recording_s3_key_prefix"] == end["detail"]["recording_s3_key_prefix"], (
        f"start prefix {start['detail']['recording_s3_key_prefix']!r} differs from end prefix "
        f"{end['detail']['recording_s3_key_prefix']!r}"
    )
    duration_ms = end["detail"]["recording_duration_ms"]
    # The publisher sends a clip of _CLIP_S seconds and then disconnects, so the recording cannot run longer
    # than the clip plus the connect and disconnect margin, and holds at least a fifth of it.
    assert isinstance(duration_ms, int) and _CLIP_S * 200 <= duration_ms <= (_CLIP_S + 30) * 1000, (
        f"Recording End duration {duration_ms!r} ms is outside {_CLIP_S * 200}..{(_CLIP_S + 30) * 1000} ms "
        f"for a {_CLIP_S} s clip"
    )

    # Recording End means every file was written: the named prefix holds the recording.
    everything = _keys(s3, bucket)
    written = [k for k in everything if k.startswith(end["detail"]["recording_s3_key_prefix"])]
    assert written, f"no object under the prefix Recording End named; bucket holds {len(everything)} key(s)"
    assert any(k.endswith(".m3u8") for k in written), f"no HLS playlist under the recorded prefix: {sorted(written)[:10]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
