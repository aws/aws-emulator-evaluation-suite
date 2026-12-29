"""create-job-event-records-request-and-validated-job."""
from __future__ import annotations

import io
import json
import math
import re
import struct
import time
import wave
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-job-event-records-request-and-validated-job"
GROUP = "cross-service"
SERVICES = ["cloudtrail", "mediaconvert"]

# Event history delivers a management event within about 5 to 15 minutes; this is the ceiling.
_HISTORY_BUDGET_S = 1200
# A canceled job leaves its queue within a minute or so; the queue is deleted after that.
_CANCEL_WAIT_S = 180
# LookupEvents allows two requests per second per account and Region, so polls back off.
_PAUSE_CAP_S = 30
_TRAIL_SLOW = ("ThrottlingException", "Throttling")
_SOURCE_KEY = "source/tone.wav"


def _teardown(undo, *gone):
    """Run ``undo``; only the resource's own not-found codes mean it is already gone."""

    def _undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _undo


def _tone_wav() -> bytes:
    """One second of a 440 Hz mono tone as 16-bit PCM WAV."""
    rate = 48000
    frames = b"".join(
        struct.pack("<h", int(8000 * math.sin(2 * math.pi * 440 * i / rate))) for i in range(rate)
    )
    buf = io.BytesIO()
    with wave.open(buf, "wb") as out:
        out.setnchannels(1)
        out.setsampwidth(2)
        out.setframerate(rate)
        out.writeframes(frames)
    return buf.getvalue()


def _empty_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _service_role(ctx, iam, name, bucket):
    """A role MediaConvert may assume, reading and writing only the check's bucket."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "mediaconvert.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
                       "Resource": f"arn:aws:s3:::{bucket}/*"}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="bucket-io", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="bucket-io"), "NoSuchEntity"))
    return arn


def _settings(bucket):
    return {
        "Inputs": [{
            "FileInput": f"s3://{bucket}/{_SOURCE_KEY}",
            "AudioSelectors": {"Audio Selector 1": {"DefaultSelection": "DEFAULT"}},
        }],
        "OutputGroups": [{
            "Name": "File Group",
            "OutputGroupSettings": {
                "Type": "FILE_GROUP_SETTINGS",
                "FileGroupSettings": {"Destination": f"s3://{bucket}/encoded/"},
            },
            "Outputs": [{
                "NameModifier": "-aac",
                "ContainerSettings": {"Container": "MP4"},
                "AudioDescriptions": [{"CodecSettings": {
                    "Codec": "AAC",
                    "AacSettings": {"Bitrate": 64000, "CodingMode": "CODING_MODE_1_0",
                                    "SampleRate": 48000},
                }}],
            }],
        }],
    }


def _submit(mc, **request):
    """CreateJob, retried while MediaConvert cannot yet assume the just-created role."""
    pause = 2
    for attempt in range(10):
        try:
            return mc.create_job(**request)["Job"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ForbiddenException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16)
    raise AssertionError("unreachable")


def _cancel(mc, job_id):
    """Cancel the job and wait until it reads CANCELED, so its queue can be deleted."""
    try:
        mc.cancel_job(Id=job_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
        return
    deadline = time.monotonic() + _CANCEL_WAIT_S
    while mc.get_job(Id=job_id)["Job"]["Status"] != "CANCELED":
        if time.monotonic() > deadline:
            raise AssertionError(f"the job did not read CANCELED within {_CANCEL_WAIT_S} s")
        time.sleep(2)


def _pascal(value):
    """The event's camelCase member names in the SDK's PascalCase; map keys stay as they are."""
    if isinstance(value, list):
        return [_pascal(v) for v in value]
    if isinstance(value, dict):
        return {(k[:1].upper() + k[1:]): _pascal(v) for k, v in value.items()}
    return value


def _unmasked(settings, file_input):
    """``settings`` with the first input's FileInput, which event history writes as ``***``,
    put back; any other value there raises."""
    restored = json.loads(json.dumps(settings))
    shown = restored["Inputs"][0].get("FileInput")
    assert shown == "***", f"event history shows the input location as {shown!r}, not masked"
    restored["Inputs"][0]["FileInput"] = file_input
    return restored


def _job_record(ct, since, job_id):
    """The CreateJob record in event history whose response names ``job_id``, or None."""
    delivered = set()
    try:
        pages = ct.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "CreateJob"}],
            StartTime=since,
        )
        for page in pages:
            for event in page["Events"]:
                record = json.loads(event["CloudTrailEvent"])
                if record["eventID"] in delivered:
                    continue  # event history can hand the same event over twice
                delivered.add(record["eventID"])
                job = (record.get("responseElements") or {}).get("job") or {}
                if job.get("id") == job_id:
                    return record
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in _TRAIL_SLOW:
            raise
    return None


@tags("axis:happy-path", "cap:c1", "concern:representation", "dp:api", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """A CreateJob event history record holds the submitted settings under requestParameters and
    the job ID and validated settings, the ones GetJob returns, under responseElements; both
    mask the input file location.

    Reference: https://docs.aws.amazon.com/mediaconvert/latest/ug/logging-using-cloudtrail.html
    """
    mc = ctx.client("mediaconvert")
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-xsvc-mcjob-")
    bucket = base.lower()
    since = datetime.now(timezone.utc) - timedelta(minutes=2)

    where = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**where)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_SOURCE_KEY, Body=_tone_wav(), ContentType="audio/wav")
    role_arn = _service_role(ctx, iam, base, bucket)

    # A paused queue holds the job SUBMITTED, so nothing is transcoded before it is canceled.
    queue_arn = mc.create_queue(Name=base, Status="PAUSED", Tags={"sim2real": CHECK})["Queue"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: mc.delete_queue(Name=base), "NotFoundException"))

    settings = _settings(bucket)
    job = _submit(mc, Role=role_arn, Queue=queue_arn, Settings=settings, Tags={"sim2real": CHECK})
    job_id = job["Id"]
    ctx.on_cleanup(lambda jid=job_id: _cancel(mc, jid))
    assert re.fullmatch(r"\d{13}-[a-z0-9]{6}", job_id), f"CreateJob answered id {job_id!r}"
    held = mc.get_job(Id=job_id)["Job"]
    assert (held["Status"], held["Queue"], held["Role"]) == ("SUBMITTED", queue_arn, role_arn), (
        f"GetJob reads status {held['Status']!r}, queue match {held['Queue'] == queue_arn!r}, "
        f"role match {held['Role'] == role_arn!r}"
    )

    left = ctx.time_left()
    left = 1500.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(_HISTORY_BUDGET_S, left - _CANCEL_WAIT_S - 120))
    pause = 2
    record = _job_record(ct, since, job_id)
    while record is None:
        assert time.monotonic() < deadline, (
            f"event history held no CreateJob record for the job within {_HISTORY_BUDGET_S} s"
        )
        time.sleep(pause)
        pause = min(pause * 2, _PAUSE_CAP_S)
        record = _job_record(ct, since, job_id)

    head = (record["eventSource"], record["eventName"], record["readOnly"], record.get("errorCode"))
    assert head == ("mediaconvert.amazonaws.com", "CreateJob", False, None), (
        f"the record reads {head!r}"
    )
    asked = record["requestParameters"]
    assert (asked.get("queue"), asked.get("role")) == (queue_arn, role_arn), (
        f"requestParameters name queue match {asked.get('queue') == queue_arn!r}, role match "
        f"{asked.get('role') == role_arn!r}"
    )
    source = settings["Inputs"][0]["FileInput"]
    assert _unmasked(_pascal(asked.get("settings")), source) == settings, (
        f"requestParameters.settings differ from the submitted settings: {asked.get('settings')!r}"
    )
    answered = record["responseElements"]["job"]
    head = (answered.get("arn") == job["Arn"], answered.get("status"), answered.get("queue"))
    assert head == (True, "SUBMITTED", queue_arn), (
        f"responseElements.job reads ARN match {head[0]!r}, status {head[1]!r}, "
        f"queue match {head[2] == queue_arn!r}"
    )
    validated = _unmasked(_pascal(answered.get("settings")), source)
    assert validated == held["Settings"], (
        f"responseElements.job.settings differ from what GetJob returns; event members "
        f"{sorted(validated or {})!r}, GetJob members {sorted(held['Settings'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
