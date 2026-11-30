"""start-translation-job-rejects-two-terminologies."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-translation-job-rejects-two-terminologies"
GROUP = "validation"
SERVICES = ["translate"]

# A stop request can sit in STOP_REQUESTED for minutes before the job settles.
_SETTLE_BUDGET_S = 1500
_TERMINAL = frozenset({"STOPPED", "COMPLETED", "COMPLETED_WITH_ERROR", "FAILED"})
_GLOSSARY = b"en,es\nharbor,puerto\nlantern,farol\n"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises, naming the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, answer {answer!r}")


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _job_status(translate, job_id: str) -> str:
    props = translate.describe_text_translation_job(JobId=job_id)["TextTranslationJobProperties"]
    return props["JobStatus"]


def _settle(ctx, translate, job_id: str, budget_s: float = _SETTLE_BUDGET_S) -> str:
    """Stop the job unless it already ended, then poll until it reaches a terminal status."""
    left = ctx.time_left()
    if left is not None:
        budget_s = min(budget_s, left - 30)
    deadline = time.monotonic() + budget_s
    status = _job_status(translate, job_id)
    if status not in _TERMINAL and status != "STOP_REQUESTED":
        translate.stop_text_translation_job(JobId=job_id)
    while True:
        status = _job_status(translate, job_id)
        if status in _TERMINAL:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _jobs_named(translate, name: str) -> list[str]:
    ids: list[str] = []
    kwargs = {"Filter": {"JobName": name}}
    while True:
        page = translate.list_text_translation_jobs(**kwargs)
        ids += [j["JobId"] for j in page["TextTranslationJobPropertiesList"]]
        if not page.get("NextToken"):
            return ids
        kwargs["NextToken"] = page["NextToken"]


def _start_when_role_usable(translate, request: dict) -> dict:
    """Start the job, waiting out the new role's IAM propagation with a bounded backoff."""
    delay = 2.0
    for attempt in range(10):
        try:
            return translate.start_text_translation_job(ClientToken=uuid.uuid4().hex, **request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A batch translation job accepts one custom terminology and refuses a request naming two,
    so a job never runs with a terminology set it cannot apply; the refused job is never created.
    """
    translate = ctx.client("translate")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    bucket = ctx.unique_name("sim2real-xlterm-").lower()

    role = ctx.unique_name("sim2real-xlterm-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "translate.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=marker
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/source/*"},
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/result/*"},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="bucket-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="bucket-access"), "NoSuchEntity"
    ))

    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    create_bucket = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_bucket["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_bucket)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": marker})
    s3.put_object(Bucket=bucket, Key="source/notice.txt", Body=b"The harbor lantern is lit.")

    glossaries = []
    for label in ("ports", "lights"):
        name = ctx.unique_name(f"sim2real-xlterm-{label}-")
        translate.import_terminology(
            Name=name,
            MergeStrategy="OVERWRITE",
            TerminologyData={"File": _GLOSSARY, "Format": "CSV"},
            Tags=marker,
        )
        ctx.on_cleanup(_teardown(
            lambda n=name: translate.delete_terminology(Name=n), "ResourceNotFoundException"
        ))
        glossaries.append(name)

    request = {
        "InputDataConfig": {"S3Uri": f"s3://{bucket}/source/", "ContentType": "text/plain"},
        "OutputDataConfig": {"S3Uri": f"s3://{bucket}/result/"},
        "DataAccessRoleArn": role_arn,
        "SourceLanguageCode": "en",
        "TargetLanguageCodes": ["es"],
    }

    # fixed-wait: IAM propagation of the new role's policy exposes no condition to poll; the
    # bounded start retry below is what waits for the role itself.
    time.sleep(10)

    # Positive control: the same job with one terminology is accepted.
    single_name = ctx.unique_name("sim2real-xlterm-one-")
    started = _start_when_role_usable(
        translate, dict(request, JobName=single_name, TerminologyNames=glossaries[:1])
    )
    job_id = started["JobId"]
    ctx.on_cleanup(lambda j=job_id: _settle(ctx, translate, j))
    translate.stop_text_translation_job(JobId=job_id)
    assert started["JobStatus"] == "SUBMITTED", f"control job started as {started['JobStatus']!r}"
    props = translate.describe_text_translation_job(JobId=job_id)["TextTranslationJobProperties"]
    assert props["TerminologyNames"] == glossaries[:1], (
        f"control job carries terminologies {props.get('TerminologyNames')!r}, expected one"
    )
    assert props["JobName"] == single_name, f"control job is named {props['JobName']!r}"

    # One thing changes: a second terminology joins the first.
    pair_name = ctx.unique_name("sim2real-xlterm-two-")
    got = _refusal(lambda: translate.start_text_translation_job(
        ClientToken=uuid.uuid4().hex, JobName=pair_name, TerminologyNames=glossaries, **request
    ))
    assert got == (
        "InvalidRequestException",
        "INVALID_REQUEST: The provided input has multiple Custom Terminologies. "
        "Only 1 Custom Terminology can be used in a job.",
    ), f"two terminologies were refused with {got!r}"

    # The listing finds the control by name, and finds nothing under the refused name.
    deadline = time.monotonic() + 120
    while job_id not in _jobs_named(translate, single_name):
        assert time.monotonic() < deadline, f"control job never listed under {single_name!r}"
        time.sleep(2)
    refused = _jobs_named(translate, pair_name)
    assert refused == [], f"{len(refused)} job(s) exist under the refused request's name"

    # The stopped control job settles before its role and bucket go away.
    _settle(ctx, translate, job_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
