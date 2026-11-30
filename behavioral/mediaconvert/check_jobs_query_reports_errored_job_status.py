"""jobs-query-reports-errored-job-status."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jobs-query-reports-errored-job-status"
GROUP = "data-plane"
SERVICES = ["mediaconvert"]

_TERMINAL = ("COMPLETE", "ERROR", "CANCELED")


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-mcq-src-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _make_role(ctx, iam, bucket: str) -> str:
    """A role MediaConvert assumes, able to read and list only the check's bucket."""
    name = ctx.unique_name("sim2real-mcq-role-")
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
    access = {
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
    iam.put_role_policy(RoleName=name, PolicyName="bucket-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="bucket-access"), "NoSuchEntity"
        )
    )
    return arn


def _settings(bucket: str) -> dict:
    return {
        "Inputs": [{"FileInput": f"s3://{bucket}/never-uploaded.mov"}],
        "OutputGroups": [
            {
                "OutputGroupSettings": {
                    "Type": "FILE_GROUP_SETTINGS",
                    "FileGroupSettings": {"Destination": f"s3://{bucket}/rendered/"},
                },
                "Outputs": [
                    {
                        "ContainerSettings": {"Container": "MP4"},
                        "VideoDescription": {
                            "CodecSettings": {
                                "Codec": "H_264",
                                "H264Settings": {
                                    "RateControlMode": "QVBR",
                                    "QvbrSettings": {"QvbrQualityLevel": 6},
                                    "MaxBitrate": 1500000,
                                },
                            }
                        },
                    }
                ],
            }
        ],
    }


def _submit(mc, **kwargs) -> dict:
    """CreateJob, retried while the new role is not yet assumable by MediaConvert."""
    for attempt in range(10):
        try:
            return mc.create_job(**kwargs)["Job"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ForbiddenException" or attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 10))
    raise AssertionError("unreachable")


def _settle(mc, job_id: str) -> None:
    """Cancel the job if it is still live and wait until it is terminal."""
    try:
        mc.cancel_job(Id=job_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
        return
    deadline = time.monotonic() + 30
    while mc.get_job(Id=job_id)["Job"]["Status"] not in _TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError(f"job {job_id} did not reach a terminal status during cleanup")
        time.sleep(2)


def _delete_queue(mc, name: str) -> None:
    """DeleteQueue, retried for a bounded time while the queue still reads as in use."""
    deadline = time.monotonic() + 25
    while True:
        try:
            mc.delete_queue(Name=name)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException" or time.monotonic() > deadline:
                raise
        time.sleep(2)


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to the time left less ``reserve_s`` but not below half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _wait_terminal(mc, job_id: str, budget_s: float, cap_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        job = mc.get_job(Id=job_id)["Job"]
        if job["Status"] in _TERMINAL:
            return job
        if time.monotonic() > deadline:
            if budget_s < cap_s:
                raise TimeoutError(
                    f"job stayed {job['Status']!r}: the run budget ended first; not graded"
                )
            raise AssertionError(f"job stayed {job['Status']!r} for {budget_s}s")
        time.sleep(2)


def _query_once(mc, queue_arn: str) -> list:
    """Run one jobs query scoped to the queue and return its jobs once it is COMPLETE."""
    query_id = mc.start_jobs_query(FilterList=[{"Key": "queue", "Values": [queue_arn]}], MaxResults=5)[
        "Id"
    ]
    assert isinstance(query_id, str) and re.fullmatch(r"\d{13}-\w{6}", query_id), (
        f"StartJobsQuery minted query id {query_id!r} outside the '<13 digits>-<6 word chars>' format"
    )
    deadline = time.monotonic() + 60
    while True:
        resp = mc.get_jobs_query_results(Id=query_id)
        if resp["Status"] == "COMPLETE":
            return resp.get("Jobs", [])
        assert resp["Status"] != "ERROR", f"jobs query {query_id} ended in ERROR: {resp!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"jobs query {query_id} stayed {resp['Status']!r} for 60s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A jobs query scoped to a queue lists a job whose input could not be opened with Status ERROR
    and the same ErrorCode GetJob reports, so query results carry each job's terminal outcome.
    """
    mc = ctx.client("mediaconvert")
    bucket = _make_bucket(ctx, ctx.client("s3"))
    role_arn = _make_role(ctx, ctx.client("iam"), bucket)
    queue_name = ctx.unique_name("sim2real-mcq-queue-")
    queue_arn = mc.create_queue(Name=queue_name, Tags={"sim2real": CHECK})["Queue"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_queue(mc, queue_name), "NotFoundException"))

    job = _submit(mc, Role=role_arn, Queue=queue_arn, Settings=_settings(bucket), Tags={"sim2real": CHECK})
    job_id = job["Id"]
    ctx.on_cleanup(lambda: _settle(mc, job_id))
    assert re.fullmatch(r"\d{13}-\w{6}", job_id), (
        f"CreateJob minted job id {job_id!r} outside the documented format"
    )

    final = _wait_terminal(mc, job_id, _budget_s(ctx, 300.0, 120), 300.0)
    assert final["Status"] == "ERROR", (
        f"a job whose input object does not exist must end in ERROR, got {final['Status']!r}"
    )
    error_code = final.get("ErrorCode")
    assert isinstance(error_code, int) and error_code > 0, (
        f"an ERROR job must carry a numeric ErrorCode, got {error_code!r}"
    )

    listed = []
    delay = 2.0
    cap_s = 180.0
    timeout_s = _budget_s(ctx, cap_s, 90)
    deadline = time.monotonic() + timeout_s
    while True:
        listed = _query_once(mc, queue_arn)
        mine = [j for j in listed if j.get("Id") == job_id]
        if mine and mine[0].get("Status") == "ERROR":
            break
        if time.monotonic() > deadline:
            if timeout_s < cap_s:
                raise TimeoutError(
                    f"no completed jobs query on the queue listed job {job_id} as ERROR: the run "
                    "budget ended first; not graded"
                )
            raise AssertionError(
                f"no completed jobs query on the queue listed job {job_id} as ERROR; last results "
                f"held {[(j.get('Id'), j.get('Status')) for j in listed]!r}"
            )
        time.sleep(delay)
        delay = min(delay * 2, 10.0)

    assert [j["Id"] for j in listed] == [job_id], (
        f"a query scoped to a queue holding one job must list exactly that job, got "
        f"{[j.get('Id') for j in listed]!r}"
    )
    entry = listed[0]
    error_message = final.get("ErrorMessage")
    assert isinstance(error_message, str) and error_message, (
        f"an ERROR job must carry a non-empty ErrorMessage, got {error_message!r}"
    )
    assert entry.get("ErrorCode") == error_code, (
        f"query entry ErrorCode {entry.get('ErrorCode')!r} differs from GetJob's {error_code!r}"
    )
    assert entry.get("Queue") == queue_arn, (
        f"query entry Queue {entry.get('Queue')!r} is not the queue it was filtered on {queue_arn!r}"
    )
    assert entry.get("ErrorMessage") == error_message, (
        f"query entry ErrorMessage {entry.get('ErrorMessage')!r} differs from GetJob's {error_message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
