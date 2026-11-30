"""ingestion-job-on-deleted-library-not-found-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ingestion-job-on-deleted-library-not-found-rejected"
GROUP = "data-plane"
SERVICES = ["bedrock-data-automation"]

_TERMINAL_JOB = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED")
_LIBRARY_GONE = ("ResourceNotFoundException", "The specified library Arn not found.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _wait_for(read, done, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {seen!r}")
        time.sleep(2)


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _library_gone(bda, arn: str) -> bool:
    try:
        bda.get_data_automation_library(libraryArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A library that accepted an ingestion job refuses the same job with ResourceNotFoundException once
    it is deleted; a never-created library id is refused identically."""
    bda = ctx.client("bedrock-data-automation")
    s3 = ctx.client("s3")
    arn_head = rf"^arn:aws:bedrock:{re.escape(ctx.region)}:{ctx.account}:"

    bucket = ctx.unique_name("sim2real-bda-gone-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))

    library_arn = bda.create_data_automation_library(
        libraryName=ctx.unique_name("sim2real-gone-lib-"),
        tags=[{"key": "sim2real", "value": CHECK}],
    )["libraryArn"]
    ctx.on_cleanup(
        _teardown(lambda: bda.delete_data_automation_library(libraryArn=library_arn), "ResourceNotFoundException")
    )
    assert re.fullmatch(arn_head + r"data-automation-library/[a-zA-Z0-9-]{12,36}", library_arn), (
        f"libraryArn has an unexpected shape ({len(library_arn)} chars)"
    )

    def ingest(arn: str, entity: str):
        return bda.invoke_data_automation_library_ingestion_job(
            libraryArn=arn,
            entityType="VOCABULARY",
            operationType="UPSERT",
            inputConfiguration={
                "inlinePayload": {
                    "upsertEntitiesInfo": [
                        {"vocabulary": {"entityId": entity, "language": "EN", "phrases": [{"text": "gastroscopy"}]}}
                    ]
                }
            },
            outputConfiguration={"s3Uri": f"s3://{bucket}/jobs/"},
        )

    # Positive control: the live library accepts the job and runs it to completion.
    job_arn = ingest(library_arn, "endoscopy-terms")["jobArn"]
    assert re.fullmatch(arn_head + r"data-automation-library-ingestion-job/[a-zA-Z0-9-]{12,36}", job_arn), (
        f"jobArn has an unexpected shape ({len(job_arn)} chars)"
    )
    job = _wait_for(
        lambda: bda.get_data_automation_library_ingestion_job(libraryArn=library_arn, jobArn=job_arn)["job"],
        lambda j: j["jobStatus"] in _TERMINAL_JOB,
        "a terminal ingestion job status",
        150.0,
    )
    assert job["jobStatus"] == "COMPLETED", f"the control job ended {job['jobStatus']!r}, expected 'COMPLETED'"
    entity = bda.get_data_automation_library_entity(
        libraryArn=library_arn, entityType="VOCABULARY", entityId="endoscopy-terms"
    )["entity"]["vocabulary"]
    assert [p["text"] for p in entity["phrases"]] == ["gastroscopy"], f"ingested phrases were {entity['phrases']!r}"

    bda.delete_data_automation_library(libraryArn=library_arn)
    _wait_for(lambda: _library_gone(bda, library_arn), bool, "library deletion", 150.0)

    got = _refusal(lambda: ingest(library_arn, "endoscopy-terms-again"))
    assert got == _LIBRARY_GONE, f"an ingestion job on the deleted library gave {got!r}, expected {_LIBRARY_GONE!r}"

    listed = _refusal(lambda: bda.list_data_automation_library_ingestion_jobs(libraryArn=library_arn))
    assert listed == _LIBRARY_GONE, f"listing jobs of the deleted library gave {listed!r}, expected {_LIBRARY_GONE!r}"

    # An id of the right shape in this account and Region that no library ever had.
    never_arn = library_arn.rsplit("/", 1)[0] + "/0000aaaa1111bbbb2222"
    got_never = _refusal(lambda: ingest(never_arn, "endoscopy-terms"))
    assert got_never == _LIBRARY_GONE, (
        f"an ingestion job on a never-created library gave {got_never!r}, expected {_LIBRARY_GONE!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
