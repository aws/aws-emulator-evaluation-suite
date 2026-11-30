"""jobs-query-reports-canceled-job-status."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jobs-query-reports-canceled-job-status"
GROUP = "jobs-query"
SERVICES = ["mediaconvert"]

_TAG = {"sim2real": "jobs-query-canceled"}


def _gone(undo, *not_found: str):
    """A cleanup that runs ``undo`` and returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_role(ctx, bucket: str) -> str:
    """A role MediaConvert can assume that reads and writes only the check's own bucket."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-mcjq-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "mediaconvert.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:PutObject"],
            "Resource": f"arn:aws:s3:::{bucket}/*",
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="bucket-io", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_gone(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="bucket-io"), "NoSuchEntity"
    ))
    return arn


def _make_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mcjq-")
    kwargs = {"Bucket": bucket}
    # us-east-1 is S3's default Region and takes no LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_gone(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in _TAG.items()]}
    )
    return bucket


def _settings(bucket: str, label: str) -> dict:
    return {
        "Inputs": [{"FileInput": f"s3://{bucket}/source-{label}.mp4"}],
        "OutputGroups": [{
            "Name": "File Group",
            "OutputGroupSettings": {
                "Type": "FILE_GROUP_SETTINGS",
                "FileGroupSettings": {"Destination": f"s3://{bucket}/out-{label}/"},
            },
            "Outputs": [{
                "ContainerSettings": {"Container": "MP4"},
                "VideoDescription": {"CodecSettings": {
                    "Codec": "H_264",
                    "H264Settings": {
                        "RateControlMode": "QVBR",
                        "QvbrSettings": {"QvbrQualityLevel": 6},
                        "MaxBitrate": 2000000,
                    },
                }},
            }],
        }],
    }


def _submit(mc, role_arn: str, queue: str, bucket: str, label: str) -> str:
    """CreateJob, retrying only the ForbiddenException a freshly made role answers with."""
    delay = 2.0
    for attempt in range(8):
        try:
            job = mc.create_job(
                Role=role_arn, Queue=queue, Settings=_settings(bucket, label), Tags=_TAG
            )["Job"]
            return job["Id"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ForbiddenException" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)
    raise AssertionError("CreateJob never accepted the new role")


def _cancel_if_open(mc, job_id: str) -> None:
    """Cancel a job the check submitted unless it already reached a terminal status."""
    status = mc.get_job(Id=job_id)["Job"]["Status"]
    if status in ("SUBMITTED", "PROGRESSING"):
        mc.cancel_job(Id=job_id)


def _delete_queue(mc, name: str) -> None:
    """Delete the queue once its canceled jobs no longer hold it; bounded, with backoff."""
    delay = 2.0
    for attempt in range(10):
        try:
            mc.delete_queue(Name=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "ConflictException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.6, 15.0)


def _status_until(mc, job_id: str, want: str, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        status = mc.get_job(Id=job_id)["Job"]["Status"]
        if status == want or time.monotonic() > deadline:
            return status
        time.sleep(2.0)


def _query_jobs(mc, queue_arn: str, budget_s: float) -> dict:
    """Run one jobs query over the queue and return {job id: status} once it is COMPLETE."""
    query_id = mc.start_jobs_query(
        FilterList=[{"Key": "queue", "Values": [queue_arn]}], MaxResults=20
    )["Id"]
    deadline = time.monotonic() + budget_s
    while True:
        page = mc.get_jobs_query_results(Id=query_id)
        if page["Status"] in ("COMPLETE", "ERROR"):
            break
        assert time.monotonic() < deadline, f"jobs query still {page['Status']!r} after {budget_s}s"
        time.sleep(2.0)
    assert page["Status"] == "COMPLETE", f"jobs query ended {page['Status']!r}: {page!r}"
    return {j["Id"]: j["Status"] for j in page.get("Jobs", [])}


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A jobs query over a queue reports a canceled job as CANCELED and its untouched sibling as
    SUBMITTED, so the query reads each job's current status rather than its status at submission.
    """
    mc = ctx.client("mediaconvert")
    bucket = _make_bucket(ctx)
    role_arn = _make_role(ctx, bucket)

    queue = ctx.unique_name("sim2real-mcjq-")
    queue_arn = mc.create_queue(Name=queue, Status="PAUSED", Tags=_TAG)["Queue"]["Arn"]
    ctx.on_cleanup(lambda: _delete_queue(mc, queue))

    canceled = _submit(mc, role_arn, queue, bucket, "a")
    ctx.on_cleanup(lambda jid=canceled: _cancel_if_open(mc, jid))
    waiting = _submit(mc, role_arn, queue, bucket, "b")
    ctx.on_cleanup(lambda jid=waiting: _cancel_if_open(mc, jid))

    mc.cancel_job(Id=canceled)
    final = _status_until(mc, canceled, "CANCELED", min(120.0, ctx.time_left() / 4))
    assert final == "CANCELED", f"GetJob reports the canceled job as {final!r}, expected 'CANCELED'"

    want = {canceled: "CANCELED", waiting: "SUBMITTED"}
    seen: dict = {}
    deadline = time.monotonic() + min(180.0, ctx.time_left() / 3)
    while True:
        seen = _query_jobs(mc, queue_arn, 60.0)
        if seen == want or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert seen.get(canceled) == "CANCELED", (
        f"jobs query reports the canceled job as {seen.get(canceled)!r}, expected 'CANCELED'; saw {seen!r}"
    )
    assert seen.get(waiting) == "SUBMITTED", (
        f"jobs query reports the uncanceled job as {seen.get(waiting)!r}, expected 'SUBMITTED'"
    )
    assert set(seen) == set(want), (
        f"jobs query over the queue returned {len(seen)} job(s); expected exactly the 2 submitted"
    )
    held = mc.get_job(Id=waiting)["Job"]["Status"]
    assert held == "SUBMITTED", f"the job in the paused queue moved to {held!r}, expected 'SUBMITTED'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
