"""jobs-query-reports-failed-job-error-code."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jobs-query-reports-failed-job-error-code"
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
    role = ctx.unique_name("sim2real-mcjq-err-")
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


def _query(mc, filters: list) -> list:
    """Run one jobs query to its terminal status and return the jobs it matched."""
    query_id = mc.start_jobs_query(FilterList=filters, MaxResults=20)["Id"]
    deadline = time.monotonic() + 60.0
    while time.monotonic() < deadline:
        page = mc.get_jobs_query_results(Id=query_id)
        if page.get("Status") == "COMPLETE":
            return page["Jobs"]
        assert page.get("Status") != "ERROR", f"jobs query on {filters!r} ended ERROR: {page!r}"
        time.sleep(2.0)
    raise AssertionError(f"jobs query on {filters!r} never completed")


def _until_listed(mc, filters: list, job_id: str) -> dict:
    """Repeat a jobs query until it lists ``job_id``; queries read an index updated asynchronously."""
    deadline = time.monotonic() + 180.0
    while time.monotonic() < deadline:
        for job in _query(mc, filters):
            if job["Id"] == job_id:
                return job
        time.sleep(2.0)
    raise AssertionError(f"job never appeared in a jobs query on {filters!r}")


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A job that fails on an absent input is listed by a jobs query with the same ERROR status,
    ErrorCode 1404 and ErrorMessage GetJob reports, and an errorCode filter matches only that code.

    Reference: https://docs.aws.amazon.com/mediaconvert/latest/ug/mediaconvert_error_codes.html
    """
    mc = ctx.client("mediaconvert")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mcjq-err-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_undo(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    role_arn = _transcode_role(ctx, bucket)

    queue = ctx.unique_name("sim2real-mcjq-err-")
    mc.create_queue(Name=queue, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda: mc.delete_queue(Name=queue), "NotFoundException"))

    absent_input = f"s3://{bucket}/never-uploaded.mp4"
    settings = {
        "Inputs": [{"FileInput": absent_input}],
        "OutputGroups": [
            {
                "Name": "File Group",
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
                                    "MaxBitrate": 2000000,
                                },
                            }
                        },
                    }
                ],
            }
        ],
    }
    job_id = _submit(mc, Role=role_arn, Queue=queue, Settings=settings, Tags={"sim2real": CHECK})["Id"]

    deadline = time.monotonic() + 240.0
    job = mc.get_job(Id=job_id)["Job"]
    while job["Status"] not in ("COMPLETE", "ERROR", "CANCELED") and time.monotonic() < deadline:
        time.sleep(2.0)
        job = mc.get_job(Id=job_id)["Job"]
    assert job["Status"] == "ERROR", f"a job reading an absent input ended {job['Status']!r}"
    code, message = job.get("ErrorCode"), job.get("ErrorMessage")
    # 1404 is the input probe failure; the message quotes the input URI the job named.
    assert code == 1404, f"a job reading an absent input failed with ErrorCode {code!r}, not 1404"
    assert isinstance(message, str) and message.startswith("Unable to open input file"), (
        f"failed job carries ErrorMessage {message!r}, not an input-open failure"
    )
    assert absent_input in message, f"failed job's ErrorMessage {message!r} does not name {absent_input!r}"

    listed = _until_listed(mc, [{"Key": "queue", "Values": [queue]}], job_id)
    reported = (listed.get("Status"), listed.get("ErrorCode"), listed.get("ErrorMessage"))
    assert reported == ("ERROR", code, message), (
        f"jobs query reported (status, code, message) {reported!r}; GetJob had {('ERROR', code, message)!r}"
    )

    by_code = _until_listed(mc, [{"Key": "errorCode", "Values": [str(code)]}], job_id)
    assert by_code.get("ErrorCode") == code, f"errorCode filter listed the job with {by_code!r}"
    other = str(code + 1)
    misses = [j["Id"] for j in _query(mc, [{"Key": "errorCode", "Values": [other]}])]
    assert job_id not in misses, f"an errorCode filter on {other!r} listed a job that failed with {code}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
