"""translation-job-role-without-input-read-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "translation-job-role-without-input-read-rejected"
GROUP = "batch-access"
SERVICES = ["s3", "translate"]

_ROLE_WAIT_S = 180.0
_STOP_WAIT_S = 900.0
_TERMINAL = ("COMPLETED", "COMPLETED_WITH_ERROR", "FAILED", "STOPPED")
_NO_READ = ("InvalidRequestException",
            "NO_READ_ACCESS_TO_S3: The provided data access role does not have proper access "
            "to the input/output S3 URI.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _access_policy(bucket: str, read_input: bool) -> str:
    readable = [f"arn:aws:s3:::{bucket}/output/*"]
    if read_input:
        readable.insert(0, f"arn:aws:s3:::{bucket}/input/*")
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": readable},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/output/*"},
        ],
    })


def _settle(ctx, translate, job_id: str) -> None:
    """Stop the job if it still runs and wait until it is terminal, before its role and bucket go."""
    props = translate.describe_text_translation_job(JobId=job_id)["TextTranslationJobProperties"]
    if props["JobStatus"] not in _TERMINAL:
        translate.stop_text_translation_job(JobId=job_id)
    left = ctx.time_left()
    cap = _STOP_WAIT_S if left is None else max(5.0, min(_STOP_WAIT_S, left - 30.0))
    deadline = time.monotonic() + cap
    while props["JobStatus"] not in _TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {props['JobStatus']!r} {cap:.0f}s after stop")
        time.sleep(2)
        props = translate.describe_text_translation_job(JobId=job_id)["TextTranslationJobProperties"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartTextTranslationJob refuses, with InvalidRequestException NO_READ_ACCESS_TO_S3, a role
    that cannot read the input folder, and accepts the identical request once that read is granted.

    Reference: https://docs.aws.amazon.com/translate/latest/dg/async-prereqs.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    translate = ctx.client("translate")

    bucket = ctx.unique_name("sim2real-xsvc-trrole-").lower()
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda b=bucket: _remove_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="input/notice.txt", ContentType="text/plain",
                  Body=b"The pool closes early on public holidays.")

    role = ctx.unique_name("sim2real-xsvc-trrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "translate.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        "CreateRole returned an ARN not naming this account and the role sent")
    iam.put_role_policy(RoleName=role, PolicyName="batch-io",
                        PolicyDocument=_access_policy(bucket, read_input=False))
    ctx.on_cleanup(_teardown(
        lambda n=role: iam.delete_role_policy(RoleName=n, PolicyName="batch-io"), "NoSuchEntity"))

    token = uuid.uuid4().hex
    request = {
        "InputDataConfig": {"S3Uri": f"s3://{bucket}/input/", "ContentType": "text/plain"},
        "OutputDataConfig": {"S3Uri": f"s3://{bucket}/output/"},
        "DataAccessRoleArn": role_arn,
        "SourceLanguageCode": "en",
        "TargetLanguageCodes": ["fr"],
    }

    # A new role's trust policy can take a while to reach Translate; only that refusal is retried.
    not_trusted = ("InvalidRequestException",
                   f"Translate is not authorized to assume role: {role_arn}. "
                   "Please update the role's trust policy.")
    refused_name = ctx.unique_name("sim2real-xsvc-trrole-")
    delay = 2.0
    for attempt in range(10):
        try:
            started = translate.start_text_translation_job(
                JobName=refused_name, ClientToken=token, **request)
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
        else:
            ctx.on_cleanup(lambda j=started["JobId"]: _settle(ctx, translate, j))
            raise AssertionError(f"a role without input read started job {started['JobStatus']!r}")
        if got != not_trusted or attempt == 9:
            break
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    shown = (got[0], (got[1] or "").replace(role_arn, "<role>"))
    assert got == _NO_READ, f"a role without input read drew {shown!r}"

    registered = translate.list_text_translation_jobs(
        Filter={"JobName": refused_name})["TextTranslationJobPropertiesList"]
    assert registered == [], f"the refused request still registered {len(registered)} job(s)"
    outputs = s3.list_objects_v2(Bucket=bucket, Prefix="output/").get("KeyCount")
    assert outputs == 0, f"the refused request still wrote {outputs!r} output object(s)"

    # Restore the one missing grant; the identical request is accepted once it is visible.
    iam.put_role_policy(RoleName=role, PolicyName="batch-io",
                        PolicyDocument=_access_policy(bucket, read_input=True))
    left = ctx.time_left()
    cap = _ROLE_WAIT_S if left is None else max(5.0, min(_ROLE_WAIT_S, left - 300.0))
    deadline = time.monotonic() + cap
    delay = 2.0
    for _ in range(10):
        try:
            started = translate.start_text_translation_job(
                JobName=ctx.unique_name("sim2real-xsvc-trrole-"), ClientToken=uuid.uuid4().hex,
                **request)
            break
        except ClientError as exc:
            seen = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
            if seen != _NO_READ or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    else:
        raise AssertionError(f"the restored role was still refused after {cap:.0f}s")
    job_id = started["JobId"]
    ctx.on_cleanup(lambda j=job_id: _settle(ctx, translate, j))
    assert re.fullmatch(r"[0-9a-f]{32}", job_id), (
        f"JobId was {len(job_id)} characters, not 32 lowercase hex digits")
    props = translate.describe_text_translation_job(JobId=job_id)["TextTranslationJobProperties"]
    # The name filter that found nothing for the refused request finds the accepted job.
    listed: list = []
    for _ in range(15):
        listed = [j["JobId"] for j in translate.list_text_translation_jobs(
            Filter={"JobName": props["JobName"]})["TextTranslationJobPropertiesList"]]
        if listed:
            break
        time.sleep(2)
    assert listed == [job_id], f"filtering by the accepted job's name listed {len(listed)} job(s)"
    accepted = (props["DataAccessRoleArn"], props["InputDataConfig"]["S3Uri"])
    assert accepted == (role_arn, f"s3://{bucket}/input/"), (
        f"the accepted job describes role match {accepted[0] == role_arn} and input {accepted[1]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
