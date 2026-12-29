"""jobs-query-reports-each-job-outcome-in-mixed-queue."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jobs-query-reports-each-job-outcome-in-mixed-queue"
GROUP = "jobs-query"
SERVICES = ["mediaconvert"]

_DONE = ("COMPLETE", "ERROR", "CANCELED")
_JOB_ID = re.compile(r"\d{13}-[a-z0-9]{6}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, want_s: float, reserve_s: float) -> float:
    """A poll deadline of ``want_s``, cut to the runner's time left less ``reserve_s``."""
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - reserve_s))


def _empty_prefix(s3, bucket: str) -> None:
    """Delete every object the jobs wrote into the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})


def _service_role(ctx, bucket: str) -> str:
    """An IAM role MediaConvert assumes, with read and write on the check's bucket only."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-mcmix-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "mediaconvert.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject"],
                "Resource": f"arn:aws:s3:::{bucket}/*",
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="own-bucket", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="own-bucket"), "NoSuchEntity")
    )
    return arn


def _job_settings(source: dict, destination: str) -> dict:
    """One input and one MP4 file output written under ``destination``."""
    return {
        "Inputs": [source],
        "OutputGroups": [
            {
                "Name": "File Group",
                "OutputGroupSettings": {
                    "Type": "FILE_GROUP_SETTINGS",
                    "FileGroupSettings": {"Destination": destination},
                },
                "Outputs": [
                    {
                        "ContainerSettings": {"Container": "MP4"},
                        "VideoDescription": {
                            "Width": 320,
                            "Height": 240,
                            "CodecSettings": {
                                "Codec": "H_264",
                                "H264Settings": {
                                    "RateControlMode": "QVBR",
                                    "QvbrSettings": {"QvbrQualityLevel": 5},
                                    "MaxBitrate": 1000000,
                                    "FramerateControl": "SPECIFIED",
                                    "FramerateNumerator": 24,
                                    "FramerateDenominator": 1,
                                },
                            }
                        },
                    }
                ],
            }
        ],
    }


def _submit(mc, **request) -> str:
    """CreateJob, retried a bounded number of times while the new role is not yet assumable."""
    for attempt in range(8):
        try:
            return mc.create_job(**request)["Job"]["Id"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ForbiddenException" or attempt == 7:
                raise
            time.sleep(min(2.0 * 2**attempt, 10.0))
    raise AssertionError("unreachable")


def _shaped(job_id: str, op: str) -> None:
    """Assert ``job_id`` is 13 digits, a hyphen and 6 lowercase alphanumerics."""
    assert isinstance(job_id, str) and _JOB_ID.fullmatch(job_id), (
        f"{op} answered id {job_id!r}, not 13 digits, a hyphen and 6 lowercase alphanumerics"
    )


def _finish(mc, job_id: str) -> None:
    """Cancel the job if it is still live, then wait until its status is terminal."""
    if mc.get_job(Id=job_id)["Job"]["Status"] in _DONE:
        return
    try:
        mc.cancel_job(Id=job_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ConflictException":
            raise
    deadline = time.monotonic() + 120.0
    while mc.get_job(Id=job_id)["Job"]["Status"] not in _DONE:
        if time.monotonic() > deadline:
            raise AssertionError("a job was still live after 120 s of cleanup")
        time.sleep(2.0)


def _drop_queue(mc, name: str) -> None:
    """DeleteQueue, retried for a bounded time while the queue still counts its jobs as live."""
    for attempt in range(8):
        try:
            mc.delete_queue(Name=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "ConflictException" or attempt == 7:
                raise
        time.sleep(min(2.0 * 2**attempt, 10.0))


def _terminal(ctx, mc, job_id: str) -> dict:
    """GetJob polled until the job reaches a terminal status."""
    deadline = time.monotonic() + _cap(ctx, 300.0, 90.0)
    while True:
        job = mc.get_job(Id=job_id)["Job"]
        if job["Status"] in _DONE:
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"a job stayed {job['Status']!r} past its deadline")
        time.sleep(2.0)


def _role_ready(ctx, mc, role_arn: str, queue: str, missing: str, destination: str) -> None:
    """Submit an absent-input probe job to ``queue`` until it fails reading the input (1404).

    A new role can be accepted by CreateJob before MediaConvert can assume it or use its S3
    grant; the job then fails with 1434 or 1401 instead, and only resubmitting shows it is ready.
    """
    probe = _job_settings({"FileInput": missing}, destination)
    for attempt in range(6):
        probe_id = _submit(mc, Role=role_arn, Queue=queue, Settings=probe, Tags={"sim2real": CHECK})
        ctx.on_cleanup(lambda i=probe_id: _finish(mc, i))
        job = _terminal(ctx, mc, probe_id)
        code = job.get("ErrorCode")
        if code == 1404:
            return
        if code not in (1434, 1401) or attempt == 5:
            raise AssertionError(f"a probe job ended {job['Status']!r} with ErrorCode {code!r}")
        time.sleep(min(2.0 * 2**attempt, 10.0))


def _query(mc, filters: list) -> list:
    """Run one jobs query to COMPLETE and return every job across its pages."""
    jobs, token = [], None
    for _ in range(10):
        start = {"FilterList": filters, "MaxResults": 20}
        if token:
            start["NextToken"] = token
        query_id = mc.start_jobs_query(**start)["Id"]
        _shaped(query_id, "StartJobsQuery")
        deadline = time.monotonic() + 90.0
        while True:
            page = mc.get_jobs_query_results(Id=query_id)
            status = page.get("Status")
            if status == "COMPLETE":
                break
            assert status != "ERROR", f"a jobs query on {filters!r} ended ERROR"
            if time.monotonic() > deadline:
                raise AssertionError(f"a jobs query on {filters!r} stayed {status!r}")
            time.sleep(2.0)
        jobs.extend(page.get("Jobs", []))
        token = page.get("NextToken")
        if not token:
            return jobs
    raise AssertionError(f"a jobs query on {filters!r} still had pages after 10 queries")


def _listed_as(ctx, mc, filters: list, want: dict) -> dict:
    """Repeat the query until it lists exactly the ids in ``want``, each at its terminal status.

    The query reads an index MediaConvert updates after a job changes, so a fresh status may lag.
    """
    deadline = time.monotonic() + _cap(ctx, 180.0, 20.0)
    while True:
        seen = {j["Id"]: j for j in _query(mc, filters)}
        if {i: j.get("Status") for i, j in seen.items()} == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"a jobs query on {filters!r} listed {len(seen)} jobs with statuses "
                f"{sorted(str(j.get('Status')) for j in seen.values())}, not {sorted(want.values())}"
            )
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A jobs query over a queue holding one completed and one failed job lists each under its own
    id with its own outcome: only the failed job carries an ErrorCode and an ErrorMessage, and
    a status filter separates the two.

    Reference: https://docs.aws.amazon.com/mediaconvert/latest/ug/mediaconvert_error_codes.html
    """
    mc = ctx.client("mediaconvert")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-mcmix-").lower()
    where = {} if ctx.region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    ctx.on_cleanup(_teardown(lambda: _empty_prefix(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    role_arn = _service_role(ctx, bucket)

    warm_queue = ctx.unique_name("sim2real-mcmix-warm-")
    mc.create_queue(Name=warm_queue, Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_queue(mc, warm_queue))
    queue = ctx.unique_name("sim2real-mcmix-")
    mc.create_queue(Name=queue, Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_queue(mc, queue))

    missing = f"s3://{bucket}/nothing-here/source.mp4"
    _role_ready(ctx, mc, role_arn, warm_queue, missing, f"s3://{bucket}/probe/")

    generated = _job_settings({"VideoGenerator": {"Duration": 1000}}, f"s3://{bucket}/made/")
    made_id = _submit(mc, Role=role_arn, Queue=queue, Settings=generated, Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _finish(mc, made_id))
    _shaped(made_id, "CreateJob")

    broken = _job_settings({"FileInput": missing}, f"s3://{bucket}/broken/")
    broken_id = _submit(mc, Role=role_arn, Queue=queue, Settings=broken, Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _finish(mc, broken_id))
    _shaped(broken_id, "CreateJob")
    assert made_id != broken_id, "two CreateJob calls answered the same job id"

    made = _terminal(ctx, mc, made_id)
    failed = _terminal(ctx, mc, broken_id)
    assert made["Status"] == "COMPLETE", (
        f"a 1-second generated input ended {made['Status']!r} "
        f"({made.get('ErrorCode')!r}: {made.get('ErrorMessage')!r})"
    )
    assert failed["Status"] == "ERROR", f"a job reading an absent input ended {failed['Status']!r}"
    assert failed.get("ErrorCode") == 1404, (
        f"a job reading an absent input failed with ErrorCode {failed.get('ErrorCode')!r}, not 1404"
    )
    reason = failed.get("ErrorMessage")
    assert isinstance(reason, str) and missing in reason, (
        f"the failed job's ErrorMessage {reason!r} does not name the input {missing!r}"
    )

    written = [
        o["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for o in page.get("Contents", [])
    ]
    assert any(k.startswith("made/") and k.endswith(".mp4") for k in written), (
        f"the completed job wrote no MP4 under made/; the bucket holds {sorted(written)}"
    )
    assert not [k for k in written if k.startswith("broken/")], (
        f"the failed job wrote output: {sorted(k for k in written if k.startswith('broken/'))}"
    )

    by_queue = [{"Key": "queue", "Values": [queue]}]
    listed = _listed_as(ctx, mc, by_queue, {made_id: "COMPLETE", broken_id: "ERROR"})
    ok_entry, bad_entry = listed[made_id], listed[broken_id]
    assert ok_entry.get("ErrorCode") is None and ok_entry.get("ErrorMessage") is None, (
        f"the completed job's entry carries ErrorCode {ok_entry.get('ErrorCode')!r} "
        f"and ErrorMessage {ok_entry.get('ErrorMessage')!r}"
    )
    assert (bad_entry.get("ErrorCode"), bad_entry.get("ErrorMessage")) == (1404, reason), (
        f"the failed job's entry reports ({bad_entry.get('ErrorCode')!r}, {bad_entry.get('ErrorMessage')!r}),"
        f" while GetJob reports (1404, {reason!r})"
    )

    only_failed = by_queue + [{"Key": "status", "Values": ["ERROR"]}]
    _listed_as(ctx, mc, only_failed, {broken_id: "ERROR"})
    only_done = by_queue + [{"Key": "status", "Values": ["COMPLETE"]}]
    _listed_as(ctx, mc, only_done, {made_id: "COMPLETE"})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
