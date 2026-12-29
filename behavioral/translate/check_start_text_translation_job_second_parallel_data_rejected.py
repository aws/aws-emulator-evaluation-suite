"""start-text-translation-job-second-parallel-data-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-text-translation-job-second-parallel-data-rejected"
GROUP = "validation"
SERVICES = ["translate"]

_STOPPED_OR_DONE = {"COMPLETED", "COMPLETED_WITH_ERROR", "FAILED", "STOPPED"}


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


def _refusal_of(fn) -> tuple[str, str]:
    """The ``(code, message)`` ``fn`` is refused with; an accepted call raises instead."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the job request was accepted where a refusal was expected: {accepted!r}")


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _listed_jobs(translate, job_name: str) -> list[dict]:
    """The jobs ListTextTranslationJobs returns for ``job_name``, every page read."""
    found, kwargs = [], {"Filter": {"JobName": job_name}}
    while True:
        page = translate.list_text_translation_jobs(**kwargs)
        found.extend(page.get("TextTranslationJobPropertiesList", []))
        token = page.get("NextToken")
        if not token:
            return found
        kwargs["NextToken"] = token


def _stop_listed_jobs(ctx, translate, job_name: str) -> None:
    """Stop each job filed under ``job_name``, then poll until every one has finished."""
    for job in _listed_jobs(translate, job_name):
        if job["JobStatus"] not in _STOPPED_OR_DONE:
            translate.stop_text_translation_job(JobId=job["JobId"])
        left = ctx.time_left()
        budget = 240.0 if left is None else max(5.0, min(240.0, left - 30.0))
        give_up = time.monotonic() + budget
        while True:
            described = translate.describe_text_translation_job(JobId=job["JobId"])
            state = described["TextTranslationJobProperties"]["JobStatus"]
            if state in _STOPPED_OR_DONE:
                break
            if time.monotonic() > give_up:
                raise AssertionError(f"a job filed under {job_name!r} stayed {state!r}")
            time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A batch job naming two parallel data resources is refused with InvalidRequestException before
    either name is resolved, and creates no job; naming just one of them is checked further and
    refused with ResourceNotFoundException because it does not exist.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    translate = ctx.client("translate")

    bucket = ctx.unique_name("sim2real-xlt-pd").lower()
    params = {"Bucket": bucket}
    # S3 refuses an explicit LocationConstraint naming us-east-1, its default location.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="docs/memo.txt", Body=b"Please water the plants on Friday.")

    role_name = ctx.unique_name("sim2real-xlt-pd-role")
    assume = {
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
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(assume),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket", "s3:PutObject"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            }
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="bucket-rw", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="bucket-rw"),
            "NoSuchEntity",
        )
    )

    # Names no resource was ever created under, and an output bucket that is never created, so
    # neither request below can start a job.
    first = ctx.unique_name("sim2real-xlt-pd-one")
    second = ctx.unique_name("sim2real-xlt-pd-two")
    shared = {
        "InputDataConfig": {"S3Uri": f"s3://{bucket}/docs/", "ContentType": "text/plain"},
        "OutputDataConfig": {"S3Uri": f"s3://{bucket}-unmade/out/"},
        "DataAccessRoleArn": role_arn,
        "SourceLanguageCode": "en",
        "TargetLanguageCodes": ["es"],
    }

    single_job = ctx.unique_name("sim2real-xlt-pd-single")
    ctx.on_cleanup(lambda n=single_job: _stop_listed_jobs(ctx, translate, n))
    single = _refusal_of(
        lambda: translate.start_text_translation_job(
            JobName=single_job, ParallelDataNames=[first], ClientToken=str(uuid.uuid4()), **shared
        )
    )
    assert single == (
        "ResourceNotFoundException",
        "INVALID_REQUEST: Parallel Data does not exist.",
    ), f"one unknown parallel data name was refused as {single!r}"

    pair_job = ctx.unique_name("sim2real-xlt-pd-pair")
    ctx.on_cleanup(lambda n=pair_job: _stop_listed_jobs(ctx, translate, n))
    pair = _refusal_of(
        lambda: translate.start_text_translation_job(
            JobName=pair_job,
            ParallelDataNames=[first, second],
            ClientToken=str(uuid.uuid4()),
            **shared,
        )
    )
    assert pair == (
        "InvalidRequestException",
        "INVALID_REQUEST: The provided input has multiple Parallel Data. "
        "Only 1 Parallel Data can be used in a job.",
    ), f"two parallel data names were refused as {pair!r}"

    for name in (single_job, pair_job):
        jobs = _listed_jobs(translate, name)
        assert jobs == [], f"a refused request left {len(jobs)} job(s) listed under its name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
