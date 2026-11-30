"""jobs-query-next-token-pages-every-job-once."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jobs-query-next-token-pages-every-job-once"
GROUP = "jobs-query"
SERVICES = ["mediaconvert"]


def _undo(fn, *gone: str):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _transcode_role(ctx, bucket: str) -> str:
    """A role MediaConvert assumes, able to read and write only the check's own bucket."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-mcjq-role-")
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
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject"],
                "Resource": f"arn:aws:s3:::{bucket}/*",
            },
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="bucket-io", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _undo(lambda: iam.delete_role_policy(RoleName=role, PolicyName="bucket-io"), "NoSuchEntity")
    )
    return arn


def _submit(mc, **request) -> dict:
    """CreateJob, retried a bounded number of times while the new role becomes assumable."""
    for attempt in range(10):
        try:
            return mc.create_job(**request)["Job"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ForbiddenException" or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 8.0))
    raise AssertionError("unreachable")


def _paused_job_settings(bucket: str) -> dict:
    """Minimal settings; the job waits in a paused queue and never reads its input."""
    return {
        "Inputs": [{"FileInput": f"s3://{bucket}/held/source.mp4"}],
        "OutputGroups": [
            {
                "Name": "File Group",
                "OutputGroupSettings": {
                    "Type": "FILE_GROUP_SETTINGS",
                    "FileGroupSettings": {"Destination": f"s3://{bucket}/held/out/"},
                },
                "Outputs": [
                    {
                        "ContainerSettings": {"Container": "MP4"},
                        "VideoDescription": {
                            "CodecSettings": {
                                "Codec": "H_264",
                                "H264Settings": {
                                    "RateControlMode": "QVBR",
                                    "QvbrSettings": {"QvbrQualityLevel": 5},
                                    "MaxBitrate": 1500000,
                                },
                            }
                        },
                    }
                ],
            }
        ],
    }


def _held_job(ctx, mc, role_arn: str, queue: str, bucket: str) -> str:
    job_id = _submit(
        mc, Role=role_arn, Queue=queue, Settings=_paused_job_settings(bucket), Tags={"sim2real": CHECK}
    )["Id"]
    ctx.on_cleanup(_undo(lambda: mc.cancel_job(Id=job_id), "NotFoundException"))
    return job_id


def _paused_queue(ctx, mc) -> str:
    name = ctx.unique_name("sim2real-mcjq-")
    mc.create_queue(Name=name, Status="PAUSED", Tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda: mc.delete_queue(Name=name), "NotFoundException"))
    return name


def _page(mc, **request) -> dict:
    """One jobs query, polled to completion; returns its results page."""
    query_id = mc.start_jobs_query(**request)["Id"]
    deadline = time.monotonic() + 60.0
    while time.monotonic() < deadline:
        page = mc.get_jobs_query_results(Id=query_id)
        if page.get("Status") == "COMPLETE":
            return page
        assert page.get("Status") != "ERROR", f"jobs query {request!r} ended ERROR: {page!r}"
        time.sleep(2.0)
    raise AssertionError(f"jobs query {request!r} never completed")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Following NextToken through one-job pages of a queue-filtered jobs query yields each of the
    queue's jobs exactly once, and the last page carries no NextToken.
    """
    mc = ctx.client("mediaconvert")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mcjq-pg-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_undo(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    role_arn = _transcode_role(ctx, bucket)

    queue = _paused_queue(ctx, mc)
    jobs = {_held_job(ctx, mc, role_arn, queue, bucket) for _ in range(3)}
    filters = [{"Key": "queue", "Values": [queue]}]

    deadline = time.monotonic() + 180.0
    listed: set = set()
    while time.monotonic() < deadline:
        listed = {j["Id"] for j in _page(mc, FilterList=filters, MaxResults=20)["Jobs"]}
        if listed == jobs:
            break
        time.sleep(2.0)
    assert listed == jobs, f"a 20-job query listed {len(listed & jobs)} of the 3 jobs in the queue"

    seen: list = []
    token = None
    for _ in range(6):
        request = {"FilterList": filters, "MaxResults": 1}
        if token:
            request["NextToken"] = token
        page = _page(mc, **request)
        assert len(page["Jobs"]) <= 1, f"a MaxResults=1 page held {len(page['Jobs'])} jobs"
        seen.extend(j["Id"] for j in page["Jobs"])
        token = page.get("NextToken")
        if not token:
            break
    assert token is None, "NextToken was still present after six one-job pages over three jobs"
    assert len(seen) == len(set(seen)), f"paging returned a job twice: {len(seen)} ids, {len(set(seen))} distinct"
    assert set(seen) == jobs, f"paging returned {len(set(seen) & jobs)} of the 3 jobs, {len(set(seen) - jobs)} others"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
