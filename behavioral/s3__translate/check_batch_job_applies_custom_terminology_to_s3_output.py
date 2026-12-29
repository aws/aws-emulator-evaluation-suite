"""batch-job-applies-custom-terminology-to-s3-output."""
from __future__ import annotations

import json
import re
import time
import uuid
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-job-applies-custom-terminology-to-s3-output"
GROUP = "batch-terminology"
SERVICES = ["s3", "translate"]

_BRAND = "Quillmark"
_BRAND_ES = "Plumarca"
_WITH_TERM = f"{_BRAND} sells notebooks and pens in every city."
_WITHOUT_TERM = "The library opens early on Saturdays."
_FINISHED = {"COMPLETED", "COMPLETED_WITH_ERROR", "FAILED", "STOPPED"}
# A small batch job takes minutes; its stop request can take as long to settle.
_JOB_BUDGET_S = 1500.0
_STOP_WAIT_S = 900.0


def _gone(undo, *missing):
    """Cleanup that runs ``undo`` and accepts only the resource's own not-found codes."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _go


def _status(translate, job_id: str) -> str:
    return translate.describe_text_translation_job(JobId=job_id)["TextTranslationJobProperties"]["JobStatus"]


def _hold_while_running(translate, jobs: list[str]) -> None:
    """Raise instead of deleting a dependency a job that is still running uses."""
    running = sorted(s for j in jobs if (s := _status(translate, j)) not in _FINISHED)
    if running:
        raise AssertionError(f"kept: {len(running)} job(s) still running, statuses {running!r}")


def _empty_then_delete(s3, translate, jobs: list[str], bucket: str) -> None:
    _hold_while_running(translate, jobs)
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if batch:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _translate_role(ctx, iam, translate, jobs: list[str], bucket: str) -> str:
    """A Translate service role reading ``src/`` and reading and writing ``dst/``."""
    name = ctx.unique_name("sim2real-xsvc-trl-term-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "translate.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _drop_role(n=name) -> None:
        _hold_while_running(translate, jobs)
        iam.delete_role(RoleName=n)

    ctx.on_cleanup(_gone(_drop_role, "NoSuchEntity"))
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": [
                f"arn:aws:s3:::{bucket}/src/*", f"arn:aws:s3:::{bucket}/dst/*"]},
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/dst/*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="job-data", PolicyDocument=json.dumps(grants))

    def _drop_grants(n=name) -> None:
        _hold_while_running(translate, jobs)
        iam.delete_role_policy(RoleName=n, PolicyName="job-data")

    ctx.on_cleanup(_gone(_drop_grants, "NoSuchEntity"))
    return arn


def _start_when_assumable(translate, **request) -> dict:
    """Start the job, retrying while Translate still refuses a just-created role."""
    wait = 2.0
    for attempt in range(10):
        try:
            return translate.start_text_translation_job(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 20.0)
    raise AssertionError("unreachable")


def _until_finished(ctx, translate, job_id: str) -> dict:
    left = ctx.time_left()
    left = _JOB_BUDGET_S if left is None else left
    deadline = time.monotonic() + max(30.0, min(_JOB_BUDGET_S, left - 120.0))
    while True:
        props = translate.describe_text_translation_job(JobId=job_id)["TextTranslationJobProperties"]
        if props["JobStatus"] in _FINISHED:
            return props
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {props['JobStatus']!r} when the time ran out")
        time.sleep(2)


def _halt(translate, jobs: list[str]) -> None:
    """Stop each job still running and wait for every one to reach a terminal status."""
    for j in jobs:
        if _status(translate, j) not in _FINISHED:
            translate.stop_text_translation_job(JobId=j)
    deadline = time.monotonic() + _STOP_WAIT_S
    for j in jobs:
        while (s := _status(translate, j)) not in _FINISHED:
            if time.monotonic() > deadline:
                raise AssertionError(f"a job is still {s!r} after the stop request")
            time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch job named with a custom terminology writes the terminology's target term into the
    S3 output document holding the source term, and its details file records the applied term.

    Reference: https://docs.aws.amazon.com/translate/latest/dg/how-custom-terminology.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    translate = ctx.client("translate")
    jobs: list[str] = []

    bucket = ctx.unique_name("sim2real-xsvc-trl-term-").lower()
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(_gone(lambda b=bucket: _empty_then_delete(s3, translate, jobs, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role_arn = _translate_role(ctx, iam, translate, jobs, bucket)
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/sim2real-xsvc-trl-term-.+", role_arn), (
        f"role ARN has an unexpected shape: {role_arn!r}")

    glossary = ctx.unique_name("sim2real-xsvc-trl-term-")
    translate.import_terminology(
        Name=glossary,
        MergeStrategy="OVERWRITE",
        TerminologyData={"File": f"en,es\n{_BRAND},{_BRAND_ES}\n".encode("utf-8"), "Format": "CSV"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )

    def _drop_glossary(g=glossary) -> None:
        _hold_while_running(translate, jobs)
        translate.delete_terminology(Name=g)

    ctx.on_cleanup(_gone(_drop_glossary, "ResourceNotFoundException"))

    s3.put_object(Bucket=bucket, Key="src/brand.txt", Body=_WITH_TERM.encode("utf-8"),
                  ContentType="text/plain")
    s3.put_object(Bucket=bucket, Key="src/plain.txt", Body=_WITHOUT_TERM.encode("utf-8"),
                  ContentType="text/plain")

    started = _start_when_assumable(
        translate,
        JobName=ctx.unique_name("sim2real-xsvc-trl-term-"),
        InputDataConfig={"S3Uri": f"s3://{bucket}/src/", "ContentType": "text/plain"},
        OutputDataConfig={"S3Uri": f"s3://{bucket}/dst/"},
        DataAccessRoleArn=role_arn,
        SourceLanguageCode="en",
        TargetLanguageCodes=["es"],
        TerminologyNames=[glossary],
        ClientToken=uuid.uuid4().hex,
    )
    job_id = started["JobId"]
    jobs.append(job_id)
    ctx.on_cleanup(lambda: _halt(translate, jobs))
    assert re.fullmatch(r"[0-9a-f]{32}", job_id), f"job id has an unexpected shape: {job_id!r}"

    props = _until_finished(ctx, translate, job_id)
    assert props["JobStatus"] == "COMPLETED", (
        f"job ended {props['JobStatus']!r} with message {props.get('Message')!r}, expected COMPLETED")
    assert props["TerminologyNames"] == [glossary], (
        f"the job lists terminologies {props['TerminologyNames']!r}, expected only its own")
    out = urlparse(props["OutputDataConfig"]["S3Uri"])
    assert out.scheme == "s3" and out.netloc == bucket, f"output location is {out.geturl()!r}"
    base = out.path.lstrip("/")
    if base and not base.endswith("/"):
        base += "/"

    branded = s3.get_object(Bucket=bucket, Key=f"{base}es.brand.txt")["Body"].read().decode("utf-8")
    assert _BRAND_ES in branded and _BRAND not in branded, (
        f"es.brand.txt reads {branded!r}: expected the glossary term {_BRAND_ES!r} in place of "
        f"{_BRAND!r}")
    plain = s3.get_object(Bucket=bucket, Key=f"{base}es.plain.txt")["Body"].read().decode("utf-8")
    assert plain.strip() and _BRAND_ES not in plain, (
        f"es.plain.txt reads {plain!r}: expected a translation without the glossary term")

    details = json.loads(s3.get_object(
        Bucket=bucket, Key=f"{base}details/es.auxiliary-translation-details.json")["Body"].read())
    by_file = {d["sourceFile"]: d for d in details["details"]}
    assert set(by_file) == {"brand.txt", "plain.txt"}, (
        f"details file lists source files {sorted(by_file)!r}")
    applied = by_file["brand.txt"].get("auxiliaryData", {}).get("appliedTerminologies", [])
    terms = {(a["name"], t["sourceText"], t["targetText"]) for a in applied for t in a["terms"]}
    assert terms == {(glossary, _BRAND, _BRAND_ES)}, (
        f"brand.txt records applied terms {sorted(terms)!r}, expected the glossary's one term")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
