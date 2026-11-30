"""start-sentiment-job-document-reader-with-line-input-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-sentiment-job-document-reader-with-line-input-rejected"
GROUP = "job-validation"
SERVICES = ["comprehend"]

TERMINAL = ("COMPLETED", "FAILED", "STOPPED")


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; an accepted call is a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _gone(undo, *missing):
    """Run ``undo``; only the named not-found codes count as already deleted."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in missing:
            raise


def _jobs_named(comprehend, job_name):
    found = []
    for page in comprehend.get_paginator("list_sentiment_detection_jobs").paginate(
        Filter={"JobName": job_name}
    ):
        found.extend(page["SentimentDetectionJobPropertiesList"])
    return found


def _settle_job(comprehend, job_id):
    """Teardown: stop the job if it still runs, then wait until it is terminal."""
    deadline = time.monotonic() + 600.0
    pause = 2.0
    while True:
        props = comprehend.describe_sentiment_detection_job(JobId=job_id)[
            "SentimentDetectionJobProperties"
        ]
        if props["JobStatus"] in TERMINAL:
            return
        if props["JobStatus"] in ("SUBMITTED", "IN_PROGRESS"):
            _gone(lambda: comprehend.stop_sentiment_detection_job(JobId=job_id), "JobNotFoundException")
        if time.monotonic() > deadline:
            raise AssertionError(f"sentiment job still {props['JobStatus']!r} at teardown")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartSentimentDetectionJob refuses a DocumentReaderConfig on ONE_DOC_PER_LINE input with
    InvalidRequestException and starts no job; the same request without it starts the job.

    Reference: https://docs.aws.amazon.com/comprehend/latest/APIReference/API_InputDataConfig.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    comprehend = ctx.client("comprehend")

    bucket = ctx.unique_name("sim2real-snt-").lower().replace("_", "-")[:63]
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def empty_and_delete():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(lambda: _gone(empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(
        Bucket=bucket,
        Key="reviews/batch.txt",
        Body=b"The hotel staff were friendly and the room was spotless.\n",
    )

    role_name = ctx.unique_name("sim2real-snt-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "comprehend.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def drop_role():
        _gone(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="reviews-io"), "NoSuchEntity")
        _gone(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity")

    ctx.on_cleanup(drop_role)
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="reviews-io",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
                {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
                 "Resource": f"arn:aws:s3:::{bucket}/*"},
            ],
        }),
    )
    # fixed-wait: IAM propagation of the role's S3 access has no condition to poll, and a job that
    # starts before it lands fails on its output write instead of being refused.
    time.sleep(20)

    job_name = ctx.unique_name("sim2real-snt-job-")
    line_input = {"S3Uri": f"s3://{bucket}/reviews/", "InputFormat": "ONE_DOC_PER_LINE"}
    with_reader = dict(
        line_input,
        DocumentReaderConfig={"DocumentReadAction": "TEXTRACT_DETECT_DOCUMENT_TEXT"},
    )

    def start(input_config):
        return comprehend.start_sentiment_detection_job(
            JobName=job_name,
            LanguageCode="en",
            DataAccessRoleArn=role_arn,
            InputDataConfig=input_config,
            OutputDataConfig={"S3Uri": f"s3://{bucket}/scores/"},
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    code, message = _refusal(lambda: start(with_reader))
    assert (code, message) == (
        "InvalidRequestException",
        "INVALID_INPUT_DATA_CONFIG: Only ONE_DOC_PER_FILE input format is supported with "
        "DocumentReaderConfig",
    ), f"a reader config on line input answered {code!r} {message!r}"

    # Restore: drop only the reader config; the identical request now starts the job.
    pause = 2.0
    for attempt in range(8):
        try:
            started = start(line_input)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
        time.sleep(pause)  # IAM propagation of the new role exposes no condition to poll
        pause = min(pause * 2, 15.0)
    job_id = started["JobId"]
    ctx.on_cleanup(lambda: _settle_job(comprehend, job_id))
    assert started["JobStatus"] in ("SUBMITTED", "IN_PROGRESS"), started

    # The listing may trail a start. Once the later, accepted job is listed, a job the earlier
    # refused request had started would be listed too, so the name must then select exactly one.
    deadline = time.monotonic() + 120.0
    listed_ids = [job["JobId"] for job in _jobs_named(comprehend, job_name)]
    while job_id not in listed_ids:
        if time.monotonic() > deadline:
            raise AssertionError(f"the started job was never listed under {job_name!r}: {listed_ids!r}")
        time.sleep(2.0)
        listed_ids = [job["JobId"] for job in _jobs_named(comprehend, job_name)]
    assert len(listed_ids) == 1, (
        f"{len(listed_ids)} jobs are listed under {job_name!r}; the refused request must start none"
    )
    props = comprehend.describe_sentiment_detection_job(JobId=job_id)["SentimentDetectionJobProperties"]
    assert props["InputDataConfig"]["InputFormat"] == "ONE_DOC_PER_LINE", props["InputDataConfig"]
    assert "DocumentReaderConfig" not in props["InputDataConfig"], props["InputDataConfig"]
    assert props["JobName"] == job_name, f"job name read back as {props['JobName']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
