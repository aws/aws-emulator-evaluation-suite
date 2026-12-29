"""create-job-on-missing-queue-rejected-and-event-records-not-found."""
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

CHECK = "create-job-on-missing-queue-rejected-and-event-records-not-found"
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


def _refused(fn):
    """The (code, message) ``fn`` is refused with; an accepted call raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted, answering {answer!r}")


def _queue_jobs(mc, queue_arn):
    """Every job id ListJobs reports on the queue."""
    pages = mc.get_paginator("list_jobs").paginate(Queue=queue_arn)
    return [j["Id"] for page in pages for j in page["Jobs"]]


def _by_queue(ct, since, queues):
    """``{queue ARN: [record]}`` of CreateJob records in event history naming one of ``queues``."""
    found = {}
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
                named = (record.get("requestParameters") or {}).get("queue")
                if named in queues and record.get("errorCode") != "ForbiddenException":
                    found.setdefault(named, []).append(record)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in _TRAIL_SLOW:
            raise
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """CreateJob naming a queue that does not exist is refused with NotFoundException while the
    same request on a real queue is accepted; event history records both as CreateJob, the
    refusal with its code and error details in place of a job.

    Reference: https://docs.aws.amazon.com/mediaconvert/latest/ug/logging-using-cloudtrail.html
    """
    mc = ctx.client("mediaconvert")
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-xsvc-mcnoq-")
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
    absent_arn = f"{queue_arn}-never-created"

    settings = _settings(bucket)
    job = _submit(mc, Role=role_arn, Queue=queue_arn, Settings=settings, Tags={"sim2real": CHECK})
    job_id = job["Id"]
    ctx.on_cleanup(lambda jid=job_id: _cancel(mc, jid))
    assert job["Status"] == "SUBMITTED", f"the control job answered status {job['Status']!r}"

    got = _refused(lambda: mc.create_job(Role=role_arn, Queue=absent_arn, Settings=settings,
                                         Tags={"sim2real": CHECK}))
    assert got == ("NotFoundException", "The resource you specified in queue was not found."), (
        f"CreateJob on a queue that does not exist answered {got!r}"
    )
    listed = _refused(lambda: mc.list_jobs(Queue=absent_arn))
    assert listed == ("NotFoundException", "The resource you specified in queue was not found."), (
        f"ListJobs on the absent queue answered {listed!r}"
    )
    held = _queue_jobs(mc, queue_arn)
    settle = time.monotonic() + 60
    while job_id not in held and time.monotonic() < settle:
        time.sleep(2)
        held = _queue_jobs(mc, queue_arn)
    assert held == [job_id], f"the real queue holds {len(held)} jobs, expected the control alone"

    left = ctx.time_left()
    left = 1500.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(_HISTORY_BUDGET_S, left - _CANCEL_WAIT_S - 120))
    pause = 2
    wanted = {queue_arn, absent_arn}
    records = _by_queue(ct, since, wanted)
    while set(records) != wanted:
        assert time.monotonic() < deadline, (
            f"within {_HISTORY_BUDGET_S} s event history held CreateJob records for "
            f"{len(records)} of the 2 queues"
        )
        time.sleep(pause)
        pause = min(pause * 2, _PAUSE_CAP_S)
        records = _by_queue(ct, since, wanted)

    ok, bad = records[queue_arn], records[absent_arn]
    assert (len(ok), len(bad)) == (1, 1), (
        f"one accepted and one refused call produced {len(ok)} and {len(bad)} records"
    )
    view = [(r["eventSource"], r["eventName"], r["readOnly"], r.get("errorCode")) for r in ok + bad]
    assert view == [("mediaconvert.amazonaws.com", "CreateJob", False, None),
                    ("mediaconvert.amazonaws.com", "CreateJob", False, "NotFoundException")], (
        f"the accepted and refused records read {view!r}"
    )
    err = bad[0].get("responseElements") or {}
    view = (err.get("errorType"), err.get("httpStatus"), err.get("message"),
            err.get("operation"), err.get("settingsValidationErrorsJsonBlob"))
    assert view == ("NotFoundException", 404, "The resource you specified in queue was not found.",
                    "CreateJob", ""), (
        f"the refused record's responseElements read {view!r}; members {sorted(err)!r}"
    )
    assert "job" not in err, "the refused record's responseElements name a job"
    assert ((ok[0].get("responseElements") or {}).get("job") or {}).get("id") == job_id, (
        "the accepted record's responseElements do not name the control job"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
