"""jobs-query-next-token-pages-through-queue-jobs."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jobs-query-next-token-pages-through-queue-jobs"
GROUP = "jobs-query"
SERVICES = ["mediaconvert"]

_TAG = {"sim2real": "jobs-query-paging"}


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


def _own_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-mcpg-")
    args = {"Bucket": name}
    # us-east-1 is S3's default Region and takes no LocationConstraint.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_gone(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=name, Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in _TAG.items()]}
    )
    return name


def _service_role(ctx, bucket: str) -> str:
    """A role for MediaConvert limited to object access in the check's bucket."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-mcpg-")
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
    scope = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:PutObject"],
            "Resource": f"arn:aws:s3:::{bucket}/*",
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="media-io", PolicyDocument=json.dumps(scope))
    ctx.on_cleanup(_gone(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="media-io"), "NoSuchEntity"
    ))
    return arn


def _job_settings(bucket: str, n: int) -> dict:
    return {
        "Inputs": [{"FileInput": f"s3://{bucket}/take-{n}.mov"}],
        "OutputGroups": [{
            "Name": "File Group",
            "OutputGroupSettings": {
                "Type": "FILE_GROUP_SETTINGS",
                "FileGroupSettings": {"Destination": f"s3://{bucket}/renders/{n}/"},
            },
            "Outputs": [{
                "ContainerSettings": {"Container": "MP4"},
                "VideoDescription": {"CodecSettings": {
                    "Codec": "H_264",
                    "H264Settings": {
                        "RateControlMode": "QVBR",
                        "QvbrSettings": {"QvbrQualityLevel": 7},
                        "MaxBitrate": 3000000,
                    },
                }},
            }],
        }],
    }


def _enqueue(mc, role: str, queue: str, bucket: str, n: int) -> str:
    """CreateJob, retrying only the ForbiddenException a just-created role can draw."""
    delay = 2.0
    for attempt in range(8):
        try:
            return mc.create_job(
                Role=role, Queue=queue, Settings=_job_settings(bucket, n), Tags=_TAG
            )["Job"]["Id"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ForbiddenException" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)
    raise AssertionError("CreateJob never accepted the new role")


def _cancel_open(mc, job_id: str) -> None:
    if mc.get_job(Id=job_id)["Job"]["Status"] in ("SUBMITTED", "PROGRESSING"):
        mc.cancel_job(Id=job_id)


def _drop_queue(mc, name: str) -> None:
    """Delete the queue once its canceled jobs release it; bounded, with backoff."""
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


def _completed(mc, query_id: str, budget_s: float) -> dict:
    """GetJobsQueryResults polled until the query is COMPLETE."""
    deadline = time.monotonic() + budget_s
    while True:
        got = mc.get_jobs_query_results(Id=query_id)
        if got["Status"] in ("COMPLETE", "ERROR"):
            break
        assert time.monotonic() < deadline, f"jobs query still {got['Status']!r} after {budget_s}s"
        time.sleep(2.0)
    assert got["Status"] == "COMPLETE", f"jobs query ended {got['Status']!r}: {got!r}"
    return got


def _pages(mc, queue_arn: str) -> list:
    """Each page of a one-job-per-page jobs query over the queue, following NextToken."""
    pages: list = []
    token = None
    for _ in range(6):
        args = {"FilterList": [{"Key": "queue", "Values": [queue_arn]}], "MaxResults": 1}
        if token:
            args["NextToken"] = token
        got = _completed(mc, mc.start_jobs_query(**args)["Id"], 60.0)
        pages.append([j["Id"] for j in got.get("Jobs", [])])
        token = got.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"jobs query over 3 jobs still paging after 6 pages: {pages!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A jobs query with MaxResults 1 returns exactly one job on every page that carries a
    NextToken, which a new StartJobsQuery resumes from, so the pages yield each queued job once.
    """
    mc = ctx.client("mediaconvert")
    bucket = _own_bucket(ctx)
    role = _service_role(ctx, bucket)

    queue = ctx.unique_name("sim2real-mcpg-")
    queue_arn = mc.create_queue(Name=queue, Status="PAUSED", Tags=_TAG)["Queue"]["Arn"]
    ctx.on_cleanup(lambda: _drop_queue(mc, queue))

    jobs = []
    for n in range(3):
        job_id = _enqueue(mc, role, queue, bucket, n)
        ctx.on_cleanup(lambda jid=job_id: _cancel_open(mc, jid))
        jobs.append(job_id)

    pages: list = []
    deadline = time.monotonic() + min(180.0, ctx.time_left() / 3)
    while True:
        pages = _pages(mc, queue_arn)
        flat = [j for page in pages for j in page]
        if sorted(flat) == sorted(jobs) or time.monotonic() > deadline:
            break
        time.sleep(2.0)

    sizes = [len(page) for page in pages]
    assert all(size == 1 for size in sizes[:-1]) and sizes[-1] <= 1, (
        f"MaxResults 1 returned pages of sizes {sizes!r}; every page before the last must hold "
        "exactly one job and the last at most one"
    )
    flat = [j for page in pages for j in page]
    assert len(flat) == len(set(flat)), f"a job appeared on two pages: {pages!r}"
    assert set(flat) == set(jobs), (
        f"following NextToken returned {len(set(flat) & set(jobs))} of the 3 queued jobs "
        f"and {len(set(flat) - set(jobs))} other(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
