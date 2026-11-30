"""start-targeted-sentiment-detection-job-reader-config-with-line-format-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-targeted-sentiment-detection-job-reader-config-with-line-format-rejected"
GROUP = "job-input-validation"
SERVICES = ["comprehend", "iam", "s3"]

_LINES = [
    "The harbour ferry now leaves every twenty minutes during the summer season.",
    "Local bakeries reported strong demand for rye bread after the autumn festival.",
    "A new cycling path connects the railway station with the university campus.",
    "Volunteers planted three hundred oak saplings along the river embankment.",
    "The city library extended its weekend opening hours for exam preparation.",
    "Farmers expect a late apple harvest because of the cold and rainy spring.",
    "Engineers replaced the old wooden footbridge with a steel and glass span.",
    "The orchestra will perform two concerts in the restored town hall in May.",
]
_TERMINAL = {"COMPLETED", "FAILED", "STOPPED"}


def _error(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected the request to be refused, but it was accepted: {result!r}")


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _make_bucket(ctx, s3):
    bucket = ctx.unique_name("sim2real-behav-tsj-").lower()[:63]
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _make_role(ctx, iam, bucket):
    name = ctx.unique_name("sim2real-behav-tsj-role-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "comprehend.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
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
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="bucket-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="bucket-access"), "NoSuchEntity"
    ))
    return arn


def _start_once_role_usable(start):
    """Start the job, retrying only while a just-created role is not yet assumable by the service."""
    delay = 2.0
    for attempt in range(10):
        try:
            return start()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.6, 15.0)
    raise AssertionError("unreachable")


def _jobs_named(comprehend, job_name):
    found = []
    token = None
    while True:
        kwargs = {"Filter": {"JobName": job_name}}
        if token:
            kwargs["NextToken"] = token
        page = comprehend.list_targeted_sentiment_detection_jobs(**kwargs)
        found.extend(page["TargetedSentimentDetectionJobPropertiesList"])
        token = page.get("NextToken")
        if not token:
            return found


def _poll_listed(comprehend, job_name, budget_s=60.0):
    """JobIds a JobName filter lists, polled until the listing shows at least one."""
    deadline = time.monotonic() + budget_s
    while True:
        ids = [j["JobId"] for j in _jobs_named(comprehend, job_name)]
        if ids or time.monotonic() > deadline:
            return ids
        time.sleep(2)


def _stop_and_settle(ctx, comprehend, job_id):
    """Stop the job if it still runs and wait until it reaches a terminal status."""
    try:
        comprehend.stop_targeted_sentiment_detection_job(JobId=job_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("InvalidRequestException", "JobNotFoundException"):
            raise
    deadline = time.monotonic() + max(60.0, min(900.0, (ctx.time_left() or 900.0) - 30.0))
    while True:
        props = comprehend.describe_targeted_sentiment_detection_job(JobId=job_id)[
            "TargetedSentimentDetectionJobProperties"
        ]
        if props["JobStatus"] in _TERMINAL:
            return props["JobStatus"]
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {props['JobStatus']!r} when its wait ran out")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartTargetedSentimentDetectionJob with a DocumentReaderConfig on ONE_DOC_PER_LINE input is
    refused with InvalidRequestException and creates no job; the same input without it starts one.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    comprehend = ctx.client("comprehend")

    bucket = _make_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="input/docs.txt", Body=("\n".join(_LINES) + "\n").encode())
    role_arn = _make_role(ctx, iam, bucket)

    def _start(job_name, input_config):
        return comprehend.start_targeted_sentiment_detection_job(
            JobName=job_name,
            LanguageCode="en",
            DataAccessRoleArn=role_arn,
            InputDataConfig=input_config,
            OutputDataConfig={"S3Uri": f"s3://{bucket}/results/"},
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    plain = {"S3Uri": f"s3://{bucket}/input/", "InputFormat": "ONE_DOC_PER_LINE"}
    good_name = ctx.unique_name("sim2real-tsj-ok-")
    started = _start_once_role_usable(lambda: _start(good_name, plain))
    job_id = started["JobId"]
    ctx.on_cleanup(lambda: _stop_and_settle(ctx, comprehend, job_id))

    # The one change: a document reader configuration beside one-document-per-line input.
    with_reader = dict(plain, DocumentReaderConfig={"DocumentReadAction": "TEXTRACT_DETECT_DOCUMENT_TEXT"})
    bad_name = ctx.unique_name("sim2real-tsj-reader-")
    code, message = _error(lambda: _start(bad_name, with_reader))
    expected = "INVALID_INPUT_DATA_CONFIG: Only ONE_DOC_PER_FILE input format is supported with DocumentReaderConfig"
    assert (code, message) == ("InvalidRequestException", expected), (
        f"expected InvalidRequestException {expected!r}, got {code!r} {message!r}"
    )

    refused = _jobs_named(comprehend, bad_name)
    assert refused == [], f"the refused request left {len(refused)} job(s) behind: {refused!r}"
    listed = _poll_listed(comprehend, good_name)
    assert listed == [job_id], f"the accepted request lists jobs {listed!r}, expected only its own"
    props = comprehend.describe_targeted_sentiment_detection_job(JobId=job_id)[
        "TargetedSentimentDetectionJobProperties"
    ]
    assert props["InputDataConfig"]["InputFormat"] == "ONE_DOC_PER_LINE", (
        f"accepted job reads input as {props['InputDataConfig'].get('InputFormat')!r}"
    )
    assert "DocumentReaderConfig" not in props["InputDataConfig"], (
        f"accepted job carries a reader configuration: {props['InputDataConfig']!r}"
    )

    _stop_and_settle(ctx, comprehend, job_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
