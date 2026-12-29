"""batch-translation-writes-prefixed-documents-under-account-job-folder."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-translation-writes-prefixed-documents-under-account-job-folder"
GROUP = "batch-output"
SERVICES = ["s3", "translate"]

_JOB_WAIT_S = 1500.0
_STOP_WAIT_S = 600.0
# Each document carries a code that has no translation, so it must survive verbatim.
_DOCS = {
    "input/alpha.txt": "The library opens at nine in the morning. Ask for code QX7741 at the desk.",
    "input/nested/beta.txt": "Please return the borrowed books before Friday. Your card is QX7742.",
}
_MARKERS = {"input/alpha.txt": "QX7741", "input/nested/beta.txt": "QX7742"}
_TERMINAL = ("COMPLETED", "COMPLETED_WITH_ERROR", "FAILED", "STOPPED")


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


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-xsvc-trjob-").lower()
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda b=bucket: _remove_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _make_role(ctx, iam, bucket: str) -> str:
    """A role Translate assumes: read on the input folder, read and write on the output one."""
    name = ctx.unique_name("sim2real-xsvc-trjob-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "translate.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        "CreateRole returned an ARN not naming this account and the role sent")
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": [
                f"arn:aws:s3:::{bucket}/input/*", f"arn:aws:s3:::{bucket}/output/*"]},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/output/*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="batch-io", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="batch-io"), "NoSuchEntity"))
    return arn


def _describe(translate, job_id: str) -> dict:
    return translate.describe_text_translation_job(JobId=job_id)["TextTranslationJobProperties"]


def _wait_terminal(ctx, translate, job_id: str, wait_s: float) -> dict:
    left = ctx.time_left()
    cap = wait_s if left is None else max(5.0, min(wait_s, left - 120.0))
    deadline = time.monotonic() + cap
    while True:
        props = _describe(translate, job_id)
        if props["JobStatus"] in _TERMINAL:
            return props
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {props['JobStatus']!r} after {cap:.0f}s")
        time.sleep(2)


def _stop_and_settle(ctx, translate, job_id: str) -> None:
    """Stop a job still running, then wait until it is terminal so its role and bucket can go."""
    if _describe(translate, job_id)["JobStatus"] in _TERMINAL:
        return
    try:
        translate.stop_text_translation_job(JobId=job_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait_terminal(ctx, translate, job_id, _STOP_WAIT_S)


def _start_job(ctx, translate, bucket: str, role_arn: str) -> dict:
    """Start the job, retrying the refusal a role not yet visible to Translate draws."""
    delay = 2.0
    for attempt in range(8):
        try:
            return translate.start_text_translation_job(
                JobName=ctx.unique_name("sim2real-xsvc-trjob-"),
                InputDataConfig={"S3Uri": f"s3://{bucket}/input/", "ContentType": "text/plain"},
                OutputDataConfig={"S3Uri": f"s3://{bucket}/output/"},
                DataAccessRoleArn=role_arn,
                SourceLanguageCode="en",
                TargetLanguageCodes=["es"],
                ClientToken=uuid.uuid4().hex,
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch job writes each document, nested ones too, as <lang>.<name> into an
    <account>-TranslateText-<job id> folder under the output prefix, beside a details file.

    Reference: https://docs.aws.amazon.com/translate/latest/dg/async-results.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    translate = ctx.client("translate")

    bucket = _make_bucket(ctx, s3)
    for key, text in _DOCS.items():
        s3.put_object(Bucket=bucket, Key=key, Body=text.encode("utf-8"), ContentType="text/plain")
    role_arn = _make_role(ctx, iam, bucket)

    props: dict = {}
    for _ in range(3):
        started = _start_job(ctx, translate, bucket, role_arn)
        job_id = started["JobId"]
        ctx.on_cleanup(lambda j=job_id: _stop_and_settle(ctx, translate, j))
        assert re.fullmatch(r"[0-9a-f]{32}", job_id), (
            f"JobId was {len(job_id)} characters, not 32 lowercase hex digits")
        props = _wait_terminal(ctx, translate, job_id, _JOB_WAIT_S)
        # A role policy attached moments earlier can still be invisible when the job reads.
        if not (props["JobStatus"] == "FAILED"
                and (props.get("Message") or "").startswith(("NO_READ_ACCESS", "NO_WRITE_ACCESS"))):
            break
    assert props["JobStatus"] == "COMPLETED", (
        f"job ended {props['JobStatus']!r}, message {props.get('Message')!r}")
    details = props.get("JobDetails", {})
    counts = (details.get("InputDocumentsCount"), details.get("TranslatedDocumentsCount"),
              details.get("DocumentsWithErrorsCount"))
    assert counts == (len(_DOCS), len(_DOCS), 0), f"job document counts were {counts!r}"

    folder = f"output/{ctx.account}-TranslateText-{job_id}/"
    described_out = props["OutputDataConfig"]["S3Uri"]
    assert described_out == f"s3://{bucket}/{folder}", (
        f"described output location was {described_out!r}, expected the job folder {folder!r}")

    listed: dict = {}
    for page in s3.get_paginator("list_objects_v2").paginate(
            Bucket=bucket, Prefix=folder, FetchOwner=True):
        for obj in page.get("Contents", []):
            listed[obj["Key"]] = obj
    want = {
        f"{folder}es.alpha.txt": "input/alpha.txt",
        f"{folder}nested/es.beta.txt": "input/nested/beta.txt",
    }
    aux_key = f"{folder}details/es.auxiliary-translation-details.json"
    shown = sorted(k.replace(ctx.account, "<account>").replace(job_id, "<job>") for k in listed)
    assert set(listed) == set(want) | {aux_key}, f"output keys were {shown!r}"

    owner = s3.get_bucket_acl(Bucket=bucket)["Owner"]["ID"]
    foreign = sorted(k for k, o in listed.items() if o.get("Owner", {}).get("ID") != owner)
    assert not foreign, f"{len(foreign)} output object(s) are not owned by the bucket owner"

    for out_key, src_key in want.items():
        body = s3.get_object(Bucket=bucket, Key=out_key, ExpectedBucketOwner=ctx.account)[
            "Body"].read().decode("utf-8")
        assert _MARKERS[src_key] in body, f"{out_key[len(folder):]} lost its code: {body!r}"
        assert body.strip() != _DOCS[src_key], f"{out_key[len(folder):]} is untranslated: {body!r}"

    aux = json.loads(s3.get_object(Bucket=bucket, Key=aux_key)["Body"].read())
    langs = (aux.get("sourceLanguageCode"), aux.get("targetLanguageCode"))
    assert langs == ("en", "es"), f"details file languages were {langs!r}"
    assert aux.get("outputDataPrefix") == described_out, (
        f"details outputDataPrefix {aux.get('outputDataPrefix')!r} differs from the described one")
    pairs = {(d.get("sourceFile"), d.get("targetFile")) for d in aux.get("details", [])}
    assert pairs == {("alpha.txt", "es.alpha.txt"), ("nested/beta.txt", "nested/es.beta.txt")}, (
        f"details file pairs were {sorted(pairs)!r}")
    errors = (aux.get("documentCountWithCustomerError"), aux.get("documentCountWithServerError"))
    assert errors == ("0", "0"), f"details file error counts were {errors!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
