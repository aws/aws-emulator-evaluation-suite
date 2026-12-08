"""list-sentiment-jobs-two-criteria-filter-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-sentiment-jobs-two-criteria-filter-rejected"
GROUP = "job-listing"
SERVICES = ["comprehend"]

_TERMINAL = ("COMPLETED", "FAILED", "STOPPED")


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
    """The (code, message) ``fn`` is refused with; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _time_for_waits(ctx, reserve_s: float = 90.0) -> float:
    left = ctx.time_left()
    return max((left if left is not None else 1200.0) - reserve_s, 30.0)


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _job(comprehend, job_id: str) -> dict:
    return comprehend.describe_sentiment_detection_job(JobId=job_id)[
        "SentimentDetectionJobProperties"
    ]


def _until_terminal(comprehend, job_id: str, budget_s: float) -> dict:
    """Read the job until its status is terminal; raise once the budget is spent."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        props = _job(comprehend, job_id)
        if props["JobStatus"] in _TERMINAL:
            return props
        if time.monotonic() > deadline:
            raise AssertionError(f"sentiment job still {props['JobStatus']!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _end_job(comprehend, job_id: str, budget_s: float) -> None:
    """Stop a job that is still running, then wait for its terminal status."""
    if _job(comprehend, job_id)["JobStatus"] not in _TERMINAL:
        try:
            comprehend.stop_sentiment_detection_job(JobId=job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "JobNotFoundException":
                raise
    _until_terminal(comprehend, job_id, budget_s)


def _list(comprehend, job_filter: dict) -> list[dict]:
    rows: list[dict] = []
    for page in comprehend.get_paginator("list_sentiment_detection_jobs").paginate(
        Filter=job_filter, PaginationConfig={"PageSize": 500}
    ):
        rows.extend(page["SentimentDetectionJobPropertiesList"])
    return rows


def _named(comprehend, name: str, budget_s: float = 60.0) -> list[dict]:
    """The jobs a JobName filter lists, read until the new job shows up or the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        rows = _list(comprehend, {"JobName": name})
        if rows or time.monotonic() > deadline:
            return rows
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """ListSentimentDetectionJobs takes one filter criterion at a time: the job's name alone
    lists it with its settings, its status alone lists it once done, and both together are refused.
    """
    comprehend = ctx.client("comprehend")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    account = ctx.client("sts").get_caller_identity()["Account"]

    bucket = ctx.unique_name("sim2real-senti-filter-").lower()[:63]
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="reviews/one.txt",
                  Body=b"The hotel staff were wonderful and the room was spotless.\n")

    role_name = ctx.unique_name("sim2real-senti-filter-role-")[:64]
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"Service": "comprehend.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role_name: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="reviews-io", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": "s3:GetObject",
             "Resource": f"arn:aws:s3:::{bucket}/reviews/*"},
            {"Effect": "Allow", "Action": "s3:PutObject",
             "Resource": f"arn:aws:s3:::{bucket}/scores/*"},
        ],
    }))
    ctx.on_cleanup(_teardown(
        lambda r=role_name: iam.delete_role_policy(RoleName=r, PolicyName="reviews-io"),
        "NoSuchEntity"))
    # fixed-wait: IAM exposes no signal that a new role's policy is usable by the service.
    time.sleep(10)

    job_name = ctx.unique_name("sim2real-senti-filter-job-")[:256]
    reviews_uri = f"s3://{bucket}/reviews/"
    started = None
    for attempt in range(8):
        try:
            started = comprehend.start_sentiment_detection_job(
                InputDataConfig={"S3Uri": reviews_uri, "InputFormat": "ONE_DOC_PER_FILE"},
                OutputDataConfig={"S3Uri": f"s3://{bucket}/scores/"},
                DataAccessRoleArn=role_arn,
                JobName=job_name,
                LanguageCode="en",
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            # The service may not yet be able to assume a role created moments ago.
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    assert started is not None, "StartSentimentDetectionJob never returned"
    job_id = started["JobId"]
    ctx.on_cleanup(lambda j=job_id: _end_job(comprehend, j, _time_for_waits(ctx, 30.0)))
    assert re.fullmatch(r"[0-9a-f]{32}", job_id), f"JobId has an unexpected shape: {job_id!r}"
    job_arn = f"arn:aws:comprehend:{ctx.region}:{account}:sentiment-detection-job/{job_id}"
    assert started["JobArn"] == job_arn, (
        f"JobArn does not name the job in this account and Region: {started['JobArn']!r}")

    # Positive control: the name criterion on its own lists exactly the started job.
    named = _named(comprehend, job_name)
    assert [r["JobId"] for r in named] == [job_id], (
        f"JobName filter listed {len(named)} job(s), expected only the started one")
    row = named[0]
    assert row["JobArn"] == job_arn and row["JobName"] == job_name, (
        f"listed job's ARN or name differ from the started job: {row.get('JobName')!r}")
    assert row["LanguageCode"] == "en", f"listed LanguageCode {row.get('LanguageCode')!r}"
    assert row["DataAccessRoleArn"] == role_arn, "listed DataAccessRoleArn is not the job's role"
    assert row["InputDataConfig"]["S3Uri"] == reviews_uri, (
        f"listed input S3Uri {row['InputDataConfig'].get('S3Uri')!r}, expected {reviews_uri!r}")
    assert row["InputDataConfig"]["InputFormat"] == "ONE_DOC_PER_FILE", (
        f"listed InputFormat {row['InputDataConfig'].get('InputFormat')!r}")
    assert row.get("SubmitTime") is not None, f"listed job carries no SubmitTime: {sorted(row)!r}"

    got = _refusal(lambda: comprehend.list_sentiment_detection_jobs(
        Filter={"JobName": job_name, "JobStatus": "COMPLETED"}))
    assert got == ("InvalidRequestException",
                   "Filters, if specified, must specify exactly 1 filter."), (
        f"a filter naming both a job name and a status gave {got!r}")

    done = _until_terminal(comprehend, job_id, _time_for_waits(ctx))
    assert done["JobStatus"] == "COMPLETED", (
        f"sentiment job ended {done['JobStatus']!r} with message {done.get('Message')!r}")

    # The status criterion alone, the refused filter's other half, is accepted and lists the job.
    finished = [r for r in _list(comprehend, {"JobStatus": "COMPLETED"}) if r["JobId"] == job_id]
    assert len(finished) == 1, f"COMPLETED filter listed the job {len(finished)} time(s)"
    assert finished[0]["EndTime"] >= finished[0]["SubmitTime"], (
        f"EndTime {finished[0]['EndTime']!r} precedes SubmitTime {finished[0]['SubmitTime']!r}")

    again = _refusal(lambda: comprehend.list_sentiment_detection_jobs(
        Filter={"JobName": job_name, "JobStatus": "COMPLETED"}))
    assert again == got, f"the two-criteria filter on a finished job gave {again!r}, then {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
