"""start-text-translation-job-eleven-target-languages-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-text-translation-job-eleven-target-languages-rejected"
GROUP = "validation"
SERVICES = ["translate"]

_MAX_TARGETS = 10
_TARGETS = ["fr", "de", "es", "it", "ja", "ko", "pt", "zh", "ar", "hi", "ru"]
_ENDED = {"COMPLETED", "COMPLETED_WITH_ERROR", "FAILED", "STOPPED"}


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


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"StartTextTranslationJob was expected to refuse, it answered {answer!r}")


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _jobs_called(translate, job_name: str) -> list[dict]:
    """Every job the account lists under ``job_name``, across all pages."""
    jobs, kwargs = [], {"Filter": {"JobName": job_name}}
    while True:
        page = translate.list_text_translation_jobs(**kwargs)
        jobs.extend(page.get("TextTranslationJobPropertiesList", []))
        if not page.get("NextToken"):
            return jobs
        kwargs["NextToken"] = page["NextToken"]


def _end_jobs_called(ctx, translate, job_name: str) -> None:
    """Stop any job listed under ``job_name`` and wait until each one has ended."""
    for job in _jobs_called(translate, job_name):
        job_id = job["JobId"]
        if job["JobStatus"] not in _ENDED:
            translate.stop_text_translation_job(JobId=job_id)
        left = ctx.time_left()
        deadline = time.monotonic() + (240.0 if left is None else max(5.0, min(240.0, left - 30.0)))
        while True:
            props = translate.describe_text_translation_job(JobId=job_id)
            status = props["TextTranslationJobProperties"]["JobStatus"]
            if status in _ENDED:
                break
            if time.monotonic() > deadline:
                raise AssertionError(f"job under {job_name!r} still {status!r} at the deadline")
            time.sleep(2)


def _start_once_role_assumable(translate, **request) -> tuple[str, str]:
    """The refusal of ``request``, retried only while the new role cannot yet be assumed."""
    delay = 2.0
    for attempt in range(10):
        code, message = _refused(
            lambda: translate.start_text_translation_job(ClientToken=str(uuid.uuid4()), **request)
        )
        if not message.startswith("Translate is not authorized to assume role") or attempt == 9:
            return code, message
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A batch job naming eleven target languages is refused with InvalidRequestException naming the
    count and the limit of ten, and no job is created; the same request with ten targets passes that
    limit and is refused only because its output bucket does not exist.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    translate = ctx.client("translate")

    bucket = ctx.unique_name("sim2real-xlt-targets").lower()
    create = {"Bucket": bucket}
    # S3 refuses an explicit LocationConstraint naming us-east-1, its default location.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="source/greeting.txt", Body=b"The garden gate is painted blue.")

    role_name = ctx.unique_name("sim2real-xlt-targets-role")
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
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket", "s3:PutObject"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            }
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="job-io", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="job-io"), "NoSuchEntity"
        )
    )

    # A bucket name this check never creates: the job's output can never be written there.
    absent_output = f"s3://{bucket}-unmade/results/"
    request = {
        "InputDataConfig": {"S3Uri": f"s3://{bucket}/source/", "ContentType": "text/plain"},
        "OutputDataConfig": {"S3Uri": absent_output},
        "DataAccessRoleArn": role_arn,
        "SourceLanguageCode": "en",
    }

    ten_name = ctx.unique_name("sim2real-xlt-ten")
    ctx.on_cleanup(lambda n=ten_name: _end_jobs_called(ctx, translate, n))
    ten = _start_once_role_assumable(
        translate, JobName=ten_name, TargetLanguageCodes=_TARGETS[:_MAX_TARGETS], **request
    )
    assert ten == (
        "InvalidRequestException",
        "OUTPUT_BUCKET_NOT_FOUND: The provided output S3 bucket does not exist.",
    ), f"ten target languages with an absent output bucket were refused as {ten!r}"

    eleven_name = ctx.unique_name("sim2real-xlt-eleven")
    ctx.on_cleanup(lambda n=eleven_name: _end_jobs_called(ctx, translate, n))
    eleven = _refused(
        lambda: translate.start_text_translation_job(
            JobName=eleven_name,
            TargetLanguageCodes=_TARGETS,
            ClientToken=str(uuid.uuid4()),
            **request,
        )
    )
    expected = (
        "InvalidRequestException",
        f"INVALID_REQUEST: The provided input has {len(_TARGETS)} target languages. "
        f"Only {_MAX_TARGETS} target languages can be used in a job.",
    )
    assert eleven == expected, f"eleven target languages were refused as {eleven!r}, not {expected!r}"

    for name in (ten_name, eleven_name):
        listed = _jobs_called(translate, name)
        assert listed == [], f"a refused request still left {len(listed)} job(s) under its name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
