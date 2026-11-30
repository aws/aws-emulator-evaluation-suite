"""stop-pii-entities-detection-job-after-completion-rejected."""
from __future__ import annotations

import json
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-pii-entities-detection-job-after-completion-rejected"
GROUP = "async-jobs"
SERVICES = ["comprehend"]

_JOB_WAIT_S = 1500
_TERMINAL = ("COMPLETED", "FAILED", "STOPPED")
_DOCUMENT = "Jane Doe asked us to write back to jane@example.com about the invoice."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises, quoting the answer."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it was accepted: {result!r}")


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _job(comprehend, job_id: str) -> dict:
    return comprehend.describe_pii_entities_detection_job(JobId=job_id)[
        "PiiEntitiesDetectionJobProperties"
    ]


def _wait_terminal(ctx, comprehend, job_id: str) -> dict:
    """Poll the job until it reaches a terminal status, inside the time the runner leaves."""
    left = ctx.time_left()
    budget = _JOB_WAIT_S if left is None else max(30.0, min(_JOB_WAIT_S, left - 90))
    deadline = time.monotonic() + budget
    delay = 2.0
    while True:
        props = _job(comprehend, job_id)
        if props["JobStatus"] in _TERMINAL:
            return props
        if time.monotonic() + delay > deadline:
            raise AssertionError(
                f"job still {props['JobStatus']!r} after {budget:.0f}s; expected one of {_TERMINAL}"
            )
        time.sleep(delay)
        delay = min(delay * 1.5, 30.0)


def _settle(ctx, comprehend, job_id: str) -> None:
    """Stop the job unless it already finished, then wait for it to come to rest."""
    if _job(comprehend, job_id)["JobStatus"] not in _TERMINAL:
        try:
            comprehend.stop_pii_entities_detection_job(JobId=job_id)
        except ClientError as exc:
            # The job finished between the read and the stop; the wait below confirms it.
            if exc.response["Error"]["Code"] != "InvalidRequestException":
                raise
    _wait_terminal(ctx, comprehend, job_id)


def _start_job(comprehend, **kwargs) -> str:
    """Start the job, retrying while the new role is not yet assumable by the service."""
    delay = 2.0
    for attempt in range(10):
        try:
            return comprehend.start_pii_entities_detection_job(**kwargs)["JobId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StopPiiEntitiesDetectionJob on a COMPLETED job is refused with InvalidRequestException and
    leaves its status, end time and output as they were, while a stop on a running job is accepted.

    Reference: https://docs.aws.amazon.com/comprehend/latest/APIReference/API_StopPiiEntitiesDetectionJob.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    comprehend = ctx.client("comprehend")

    bucket = ctx.unique_name("sim2real-behav-pii-stop-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="input/note.txt", Body=_DOCUMENT.encode())

    role = ctx.unique_name("sim2real-behav-pii-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "comprehend.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="bucket-read-write", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="bucket-read-write"),
            "NoSuchEntity",
        )
    )
    # A job start is accepted before the role is usable and the job then fails on its S3 access,
    # and IAM exposes no signal for when a new role takes effect.
    time.sleep(20)  # fixed-wait: IAM role propagation to the service has no observable condition
    def job_args(name: str) -> dict:
        return {
            "InputDataConfig": {"S3Uri": f"s3://{bucket}/input/", "InputFormat": "ONE_DOC_PER_FILE"},
            "OutputDataConfig": {"S3Uri": f"s3://{bucket}/output/{name}/"},
            "Mode": "ONLY_OFFSETS",
            "DataAccessRoleArn": role_arn,
            "JobName": name,
            "LanguageCode": "en",
        }

    finished_name = ctx.unique_name("sim2real-behav-pii-done-")
    finished_id = _start_job(comprehend, **job_args(finished_name))
    ctx.on_cleanup(lambda: _settle(ctx, comprehend, finished_id))

    running_name = ctx.unique_name("sim2real-behav-pii-run-")
    running_id = _start_job(comprehend, **job_args(running_name))
    ctx.on_cleanup(lambda: _settle(ctx, comprehend, running_id))

    stopped = comprehend.stop_pii_entities_detection_job(JobId=running_id)
    assert (stopped["JobId"], stopped["JobStatus"]) == (running_id, "STOP_REQUESTED"), (
        f"stopping the running job answered {stopped['JobId']!r}/{stopped['JobStatus']!r}"
    )

    done = _wait_terminal(ctx, comprehend, finished_id)
    assert done["JobStatus"] == "COMPLETED", f"the unstopped job ended {done['JobStatus']!r}"
    output_uri = done["OutputDataConfig"]["S3Uri"]
    parsed = urlparse(output_uri)
    assert (parsed.scheme, parsed.netloc) == ("s3", bucket), f"output went to {output_uri!r}"
    prefix = parsed.path.lstrip("/")
    written = [
        obj["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
        for obj in page.get("Contents", [])
    ]
    assert written, f"the completed job wrote nothing under {output_uri!r}"

    got = _refusal(lambda: comprehend.stop_pii_entities_detection_job(JobId=finished_id))
    assert got == ("InvalidRequestException", "Job is already in terminal state."), (
        f"stopping the COMPLETED job answered {got!r}"
    )

    after = _job(comprehend, finished_id)
    assert (after["JobStatus"], after["EndTime"]) == ("COMPLETED", done["EndTime"]), (
        f"after the refused stop the job reads {after['JobStatus']!r} ending {after['EndTime']!r}, "
        f"expected 'COMPLETED' ending {done['EndTime']!r}"
    )

    rested = _wait_terminal(ctx, comprehend, running_id)
    assert rested["JobStatus"] in ("STOPPED", "COMPLETED"), (
        f"the job stopped while running ended {rested['JobStatus']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
