"""jobs-query-filter-values-or-and-keys-and."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jobs-query-filter-values-or-and-keys-and"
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


def _paused_job_settings(bucket: str, source: str) -> dict:
    """Minimal settings; the job waits in a paused queue and never reads its input."""
    return {
        "Inputs": [{"FileInput": f"s3://{bucket}/held/{source}.mp4"}],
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


def _held_job(ctx, mc, role_arn: str, queue: str, bucket: str, source: str) -> str:
    job_id = _submit(
        mc, Role=role_arn, Queue=queue, Settings=_paused_job_settings(bucket, source), Tags={"sim2real": CHECK}
    )["Id"]
    ctx.on_cleanup(_undo(lambda: mc.cancel_job(Id=job_id), "NotFoundException"))
    return job_id


def _paused_queue(ctx, mc) -> str:
    name = ctx.unique_name("sim2real-mcjq-")
    mc.create_queue(Name=name, Status="PAUSED", Tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda: mc.delete_queue(Name=name), "NotFoundException"))
    return name


def _ids(mc, filters: list) -> set:
    """Job ids one jobs query matched, after it completes."""
    query_id = mc.start_jobs_query(FilterList=filters, MaxResults=20)["Id"]
    deadline = time.monotonic() + 60.0
    while time.monotonic() < deadline:
        page = mc.get_jobs_query_results(Id=query_id)
        if page.get("Status") == "COMPLETE":
            return {j["Id"] for j in page["Jobs"]}
        assert page.get("Status") != "ERROR", f"jobs query on {filters!r} ended ERROR: {page!r}"
        time.sleep(2.0)
    raise AssertionError(f"jobs query on {filters!r} never completed")


def _indexed(mc, filters: list, job_id: str) -> None:
    """Repeat a jobs query until it lists ``job_id``; the queried index updates asynchronously."""
    deadline = time.monotonic() + 180.0
    while time.monotonic() < deadline:
        if job_id in _ids(mc, filters):
            return
        time.sleep(2.0)
    raise AssertionError(f"job never appeared in a jobs query on {filters!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Values within one jobs query filter combine with OR, and filters on different keys with AND:
    a queue filter beside a fileInput filter matches only the job satisfying both.

    Reference: https://docs.aws.amazon.com/mediaconvert/latest/apireference/jobsqueries.html
    """
    mc = ctx.client("mediaconvert")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mcjq-or-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_undo(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    role_arn = _transcode_role(ctx, bucket)

    first, second = _paused_queue(ctx, mc), _paused_queue(ctx, mc)
    source = ctx.unique_name("sim2real-clip-")
    job_first = _held_job(ctx, mc, role_arn, first, bucket, "opening")
    job_second = _held_job(ctx, mc, role_arn, second, bucket, source)
    for queue, job_id in ((first, job_first), (second, job_second)):
        _indexed(mc, [{"Key": "queue", "Values": [queue]}], job_id)

    ours = {job_first, job_second}
    one_filter = _ids(mc, [{"Key": "queue", "Values": [first, second]}])
    assert one_filter == ours, f"a queue filter naming both queues matched {sorted(one_filter)!r}"
    by_input = _ids(mc, [{"Key": "fileInput", "Values": [source]}])
    assert by_input == {job_second}, (
        f"a fileInput filter on one job's source matched {len(by_input)} job(s), "
        f"that job included: {job_second in by_input}"
    )
    both = _ids(mc, [{"Key": "queue", "Values": [second]}, {"Key": "fileInput", "Values": [source]}])
    assert both == {job_second}, (
        f"queue and fileInput filters both naming one job matched {len(both)} job(s), "
        f"that job included: {job_second in both}"
    )
    disjoint = _ids(mc, [{"Key": "queue", "Values": [first]}, {"Key": "fileInput", "Values": [source]}])
    assert disjoint == set(), (
        f"filters no single job satisfies matched {len(disjoint)} job(s): "
        f"first queue's job {job_first in disjoint}, other job {job_second in disjoint}"
    )
    only_first = _ids(mc, [{"Key": "queue", "Values": [first]}])
    assert only_first == {job_first}, (
        f"a filter on one queue matched {len(only_first)} job(s), "
        f"other queue's job included: {job_second in only_first}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
