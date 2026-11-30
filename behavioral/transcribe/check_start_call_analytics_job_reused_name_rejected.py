"""start-call-analytics-job-reused-name-rejected."""
from __future__ import annotations

import io
import json
import time
import wave

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-call-analytics-job-reused-name-rejected"
GROUP = "naming"
SERVICES = ["transcribe"]

_CONFLICT = ("ConflictException",
             "The requested job name already exists. Use a different job name.")
_NO_JOB = ("BadRequestException",
           "The requested job couldn't be found. Check the job name and try your request again.")
_ROLES = [{"ChannelId": 0, "ParticipantRole": "AGENT"},
          {"ChannelId": 1, "ParticipantRole": "CUSTOMER"}]


def _two_channel_wav() -> bytes:
    """Three seconds of 8 kHz stereo PCM, a different square wave on each channel."""
    rate = 8000
    frames = bytearray()
    for i in range(3 * rate):
        left = 700 if (i // 10) % 2 else -700
        right = 500 if (i // 16) % 2 else -500
        frames += left.to_bytes(2, "little", signed=True)
        frames += right.to_bytes(2, "little", signed=True)
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(2)
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes(bytes(frames))
    return buf.getvalue()


def _refused_with(fn):
    """(code, message) of the refusal; a call that succeeds raises instead."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call should have been refused, it returned {reply!r}")


def _until_terminal(tx, name: str, budget_s: float) -> dict:
    """GetCallAnalyticsJob polled until COMPLETED or FAILED."""
    limit = time.monotonic() + budget_s
    while True:
        job = tx.get_call_analytics_job(CallAnalyticsJobName=name)["CallAnalyticsJob"]
        if job["CallAnalyticsJobStatus"] in ("COMPLETED", "FAILED"):
            return job
        if time.monotonic() > limit:
            raise AssertionError(f"call analytics job still {job['CallAnalyticsJobStatus']!r}")
        time.sleep(2)


def _delete_job(ctx, tx, name: str) -> None:
    """Delete the job after it stops; the not-found answer means it is already gone."""
    try:
        _until_terminal(tx, name, max(30.0, min(500.0, ctx.time_left() - 30)))
        tx.delete_call_analytics_job(CallAnalyticsJobName=name)
    except ClientError as exc:
        err = exc.response["Error"]
        if (err["Code"], err["Message"]) != _NO_JOB:
            raise


def _delete_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _keys(s3, bucket: str, prefix: str) -> set:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    return {obj["Key"] for page in pages for obj in page.get("Contents", [])}


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """StartCallAnalyticsJob refuses a name an existing Call Analytics job holds; the holder
    writes <folder>/analytics/<job name>.json and the refused request writes no output. Once the
    holder is deleted, the identical refused request is accepted and writes its output.
    """
    tx = ctx.client("transcribe")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-caname-").lower()
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(lambda: _delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="calls/call.wav", Body=_two_channel_wav())

    name = ctx.unique_name("sim2real-caname-")

    def start(folder: str):
        return tx.start_call_analytics_job(
            CallAnalyticsJobName=name,
            Media={"MediaFileUri": f"s3://{bucket}/calls/call.wav"},
            OutputLocation=f"s3://{bucket}/{folder}/",
            ChannelDefinitions=_ROLES,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    start("analytics-a")
    ctx.on_cleanup(lambda: _delete_job(ctx, tx, name))

    refused = _refused_with(lambda: start("analytics-b"))
    assert refused == _CONFLICT, f"reusing the job name gave {refused!r}, want {_CONFLICT!r}"

    job = _until_terminal(tx, name, 500)
    assert job["CallAnalyticsJobStatus"] == "COMPLETED", (
        f"the job ended {job['CallAnalyticsJobStatus']!r}: {job.get('FailureReason')!r}"
    )
    roles = sorted((c["ChannelId"], c["ParticipantRole"]) for c in job["ChannelDefinitions"])
    assert roles == [(0, "AGENT"), (1, "CUSTOMER")], f"the job reads channel roles {roles!r}"

    expected_key = f"analytics-a/analytics/{name}.json"
    held = _keys(s3, bucket, "analytics-a/")
    assert expected_key in held, f"no {expected_key!r} in the output folder; it holds {held!r}"
    output = json.loads(s3.get_object(Bucket=bucket, Key=expected_key)["Body"].read())
    assert output["JobName"] == name, f"output names job {output.get('JobName')!r}, not {name!r}"
    stray = {key for key in _keys(s3, bucket, "analytics-b/") if key.endswith(".json")}
    assert stray == set(), f"the refused request wrote output {sorted(stray)!r}"

    again = _refused_with(lambda: start("analytics-b"))
    assert again == _CONFLICT, f"reusing a completed job's name gave {again!r}"

    tx.delete_call_analytics_job(CallAnalyticsJobName=name)
    gone = _refused_with(lambda: tx.get_call_analytics_job(CallAnalyticsJobName=name))
    assert gone == _NO_JOB, f"reading the deleted job gave {gone!r}, want {_NO_JOB!r}"

    start("analytics-b")
    reused = _until_terminal(tx, name, 500)
    assert reused["CallAnalyticsJobStatus"] == "COMPLETED", (
        f"the job started after the delete ended {reused['CallAnalyticsJobStatus']!r}: "
        f"{reused.get('FailureReason')!r}"
    )
    freed_key = f"analytics-b/analytics/{name}.json"
    written = _keys(s3, bucket, "analytics-b/")
    assert freed_key in written, f"no {freed_key!r} after the name was freed; found {written!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
