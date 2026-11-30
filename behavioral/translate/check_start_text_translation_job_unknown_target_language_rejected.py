"""start-text-translation-job-unknown-target-language-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-text-translation-job-unknown-target-language-rejected"
GROUP = "validation"
SERVICES = ["translate"]

_TERMINAL = {"COMPLETED", "COMPLETED_WITH_ERROR", "FAILED", "STOPPED"}
_TAG = [{"Key": "sim2real", "Value": CHECK}]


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


def _refusal(fn):
    """``(code, message, error)`` of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response
    raise AssertionError(f"expected StartTextTranslationJob to be refused, it returned {result!r}")


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _job_status(translate, job_id: str) -> str:
    return translate.describe_text_translation_job(JobId=job_id)["TextTranslationJobProperties"][
        "JobStatus"
    ]


def _settle_job(ctx, translate, job_id: str) -> str:
    """Ask a job to stop unless it already ended, then poll until it reaches a terminal status."""
    status = _job_status(translate, job_id)
    if status not in _TERMINAL:
        try:
            translate.stop_text_translation_job(JobId=job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    deadline = time.monotonic() + min(600.0, max(30.0, ctx.time_left() - 60.0))
    delay = 1.0
    while True:
        status = _job_status(translate, job_id)
        if status in _TERMINAL:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"job did not reach a terminal status; last status {status!r}")
        time.sleep(delay)
        delay = min(delay * 2, 2.0)


def _jobs_named(translate, name: str) -> list:
    found = []
    kwargs = {"Filter": {"JobName": name}}
    while True:
        page = translate.list_text_translation_jobs(**kwargs)
        found.extend(page.get("TextTranslationJobPropertiesList", []))
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]


def _start_when_role_usable(translate, **kwargs) -> dict:
    """Start the job, retrying while the freshly created role cannot yet be assumed."""
    delay = 2.0
    for attempt in range(10):
        try:
            return translate.start_text_translation_job(ClientToken=str(uuid.uuid4()), **kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "InvalidRequestException" and "assume role" in err.get(
                "Message", ""
            )
            if not propagating or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


@tags(
    "axis:rejection",
    "cap:c5",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A batch job naming an unknown target language among its targets is refused outright with
    an INVALID_REQUEST-prefixed message naming the pair, and no job is created; the same job with
    only the valid target starts.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    translate = ctx.client("translate")

    bucket = ctx.unique_name("sim2real-trjob").lower()
    create = {"Bucket": bucket}
    # us-east-1 is S3's default location and refuses an explicit LocationConstraint for itself.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAG})
    s3.put_object(
        Bucket=bucket,
        Key="input/note.txt",
        Body=b"The library opens at nine in the morning.",
        ContentType="text/plain",
    )

    role_name = ctx.unique_name("sim2real-trjob-role")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "translate.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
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
    iam.put_role_policy(RoleName=role_name, PolicyName="bucket-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="bucket-access"),
            "NoSuchEntity",
        )
    )

    job = {
        "InputDataConfig": {"S3Uri": f"s3://{bucket}/input/", "ContentType": "text/plain"},
        "OutputDataConfig": {"S3Uri": f"s3://{bucket}/output/"},
        "DataAccessRoleArn": role_arn,
        "SourceLanguageCode": "en",
    }

    control_name = ctx.unique_name("sim2real-trjob-ok")
    started = _start_when_role_usable(
        translate, JobName=control_name, TargetLanguageCodes=["fr"], **job
    )
    job_id = started["JobId"]
    ctx.on_cleanup(lambda: _settle_job(ctx, translate, job_id))
    assert started["JobStatus"] in ("SUBMITTED", "IN_PROGRESS"), (
        f"control job should start SUBMITTED or IN_PROGRESS, got {started['JobStatus']!r}"
    )

    refused_name = ctx.unique_name("sim2real-trjob-bad")
    unknown = "zz"
    code, message, response = _refusal(
        lambda: translate.start_text_translation_job(
            JobName=refused_name,
            TargetLanguageCodes=["fr", unknown],
            ClientToken=str(uuid.uuid4()),
            **job,
        )
    )
    expected = (
        "UnsupportedLanguagePairException",
        f"INVALID_REQUEST: Unsupported language pair: {job['SourceLanguageCode']} to {unknown}.",
    )
    assert (code, message) == expected, (
        f"expected the batch refusal {expected!r} naming the pair, got {(code, message)!r}"
    )
    assert response["ResponseMetadata"]["HTTPStatusCode"] == 400, (
        f"expected HTTP 400, got {response['ResponseMetadata']['HTTPStatusCode']!r}"
    )

    deadline = time.monotonic() + min(120.0, max(20.0, ctx.time_left() - 120.0))
    while True:
        listed = _jobs_named(translate, control_name)
        if listed:
            break
        if time.monotonic() > deadline:
            raise AssertionError("the started control job never appeared in a JobName-filtered list")
        time.sleep(2.0)
    assert [j["JobId"] for j in listed] == [job_id], (
        f"expected exactly the control job under its name, got {len(listed)} job(s)"
    )
    assert listed[0]["TargetLanguageCodes"] == ["fr"], (
        f"control job targets should be ['fr'], got {listed[0]['TargetLanguageCodes']!r}"
    )

    refused_jobs = _jobs_named(translate, refused_name)
    assert refused_jobs == [], (
        f"the refused job must not exist, found {len(refused_jobs)} job(s) under its name"
    )

    _settle_job(ctx, translate, job_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
