"""get-job-for-unknown-id-rejected-and-event-records-read-only-refusal."""
from __future__ import annotations

import io
import json
import math
import struct
import time
import wave
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-job-for-unknown-id-rejected-and-event-records-read-only-refusal"
GROUP = "cross-service"
SERVICES = ["cloudtrail", "mediaconvert"]

# Event history delivers a management event within about 5 to 15 minutes; this is the ceiling.
_HISTORY_BUDGET_S = 1200
_MISSING = ("NotFoundException", "The resource you specified in id was not found.")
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


def _refused(fn):
    """The (code, message) ``fn`` is refused with; an accepted call raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted, answering {answer!r}")


def _by_id(ct, since, ids):
    """``{job id: [record]}`` of GetJob records in event history naming one of ``ids``."""
    found = {}
    delivered = set()
    try:
        pages = ct.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "GetJob"}],
            StartTime=since,
        )
        for page in pages:
            for event in page["Events"]:
                record = json.loads(event["CloudTrailEvent"])
                if record["eventID"] in delivered:
                    continue  # event history can hand the same event over twice
                delivered.add(record["eventID"])
                named = (record.get("requestParameters") or {}).get("id")
                if named in ids:
                    found.setdefault(named, []).append(record)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in _TRAIL_SLOW:
            raise
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """GetJob for a well-formed id no job carries is refused with NotFoundException while GetJob of
    a held job answers it; event history records both as read-only GetJob, the refusal coded.

    Reference: https://docs.aws.amazon.com/mediaconvert/latest/ug/logging-using-cloudtrail.html
    """
    mc = ctx.client("mediaconvert")
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-xsvc-mcget-")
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

    job = _submit(mc, Role=role_arn, Queue=queue_arn, Settings=_settings(bucket),
                  Tags={"sim2real": CHECK})
    job_id = job["Id"]
    ctx.on_cleanup(lambda jid=job_id: _cancel(mc, jid))
    stamp, _, suffix = job_id.partition("-")
    assert stamp.isdigit() and len(stamp) == 13 and len(suffix) == 6, (
        f"CreateJob answered an id of an unexpected shape: {job_id!r}"
    )
    unknown = f"{stamp}-{'zzzzzz' if suffix != 'zzzzzz' else 'yyyyyy'}"

    read = mc.get_job(Id=job_id)["Job"]
    assert (read["Id"], read["Status"], read["Queue"]) == (job_id, "SUBMITTED", queue_arn), (
        f"GetJob of the held job reads status {read['Status']!r}, queue match "
        f"{read['Queue'] == queue_arn!r}"
    )
    got = _refused(lambda: mc.get_job(Id=unknown))
    assert got == _MISSING, f"GetJob for an id no job carries answered {got!r}"
    canceled = _refused(lambda: mc.cancel_job(Id=unknown))
    assert canceled == _MISSING, f"CancelJob for that id answered {canceled!r}"

    left = ctx.time_left()
    left = 1500.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(_HISTORY_BUDGET_S, left - _CANCEL_WAIT_S - 120))
    pause = 2
    wanted = {job_id, unknown}
    records = _by_id(ct, since, wanted)
    while set(records) != wanted:
        assert time.monotonic() < deadline, (
            f"within {_HISTORY_BUDGET_S} s event history held GetJob records for "
            f"{len(records)} of the 2 ids"
        )
        time.sleep(pause)
        pause = min(pause * 2, _PAUSE_CAP_S)
        records = _by_id(ct, since, wanted)

    ok, bad = records[job_id], records[unknown]
    assert ok and len(bad) == 1, f"the calls produced {len(ok)} and {len(bad)} records"
    view = [(r["eventSource"], r["eventName"], r["readOnly"], r.get("errorCode"))
            for r in (ok[0], bad[0])]
    assert view == [("mediaconvert.amazonaws.com", "GetJob", True, None),
                    ("mediaconvert.amazonaws.com", "GetJob", True, "NotFoundException")], (
        f"the answered and refused records read {view!r}"
    )
    extra = (bad[0].get("errorMessage"), bad[0].get("responseElements"))
    assert extra == (None, None), (
        f"the refused record carries errorMessage and responseElements {extra!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
