"""ingestion-job-on-deleting-library-conflict-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ingestion-job-on-deleting-library-conflict-rejected"
GROUP = "data-plane"
SERVICES = ["bedrock-data-automation"]

_DONE = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED")
_GONE = "The specified library Arn not found."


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


def _refused(fn) -> tuple[int, str, str]:
    """``(http status, code, message)`` of the refusal ``fn`` raises; a success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _library_absent(bda, arn: str) -> bool:
    try:
        bda.get_data_automation_library(libraryArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _await(read, ok, what: str, budget_s: float):
    """Read until ``ok(value)``; raise naming the last value once ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _job_arns(bda, arn: str) -> set[str]:
    seen: set[str] = set()
    request = {"libraryArn": arn}
    while True:
        page = bda.list_data_automation_library_ingestion_jobs(**request)
        seen.update(j["jobArn"] for j in page["jobs"])
        if not page.get("nextToken"):
            return seen
        request["nextToken"] = page["nextToken"]


def _drop_library(bda, arn: str) -> None:
    """Delete the library unless a delete is already under way, then wait until a read finds it gone."""
    try:
        status = bda.get_data_automation_library(libraryArn=arn)["library"]["status"]
        if status != "DELETING":
            bda.delete_data_automation_library(libraryArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _await(lambda: _library_absent(bda, arn), bool, "library removal", 120.0)


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A library read back as DELETING refuses a new ingestion job with ConflictException and stores
    nothing of it, though the same request was accepted while ACTIVE; once gone, it is not found.
    """
    bda = ctx.client("bedrock-data-automation")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-bda-delg-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))

    library_arn = bda.create_data_automation_library(
        libraryName=ctx.unique_name("sim2real-delg-lib-"),
        tags=[{"key": "sim2real", "value": CHECK}],
    )["libraryArn"]
    ctx.on_cleanup(lambda: _drop_library(bda, library_arn))
    arn_head = rf"arn:aws(|-cn|-iso|-iso-[a-z]|-us-gov):bedrock:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
    assert re.fullmatch(arn_head + r"data-automation-library/[a-zA-Z0-9-]{12,36}", library_arn), (
        f"the created library's ARN does not have the library ARN form for this Region and account "
        f"({len(library_arn)} chars)"
    )

    def submit(entity_id: str):
        return bda.invoke_data_automation_library_ingestion_job(
            libraryArn=library_arn,
            entityType="VOCABULARY",
            operationType="UPSERT",
            inputConfiguration={
                "inlinePayload": {
                    "upsertEntitiesInfo": [
                        {"vocabulary": {"entityId": entity_id, "language": "EN",
                                        "phrases": [{"text": "laparoscopy"}, {"text": "endoscopy"}]}}
                    ]
                }
            },
            outputConfiguration={"s3Uri": f"s3://{bucket}/ingest/"},
        )

    # Positive control: the ACTIVE library accepts the job and runs it to the end.
    accepted_entity = ctx.unique_name("terms-a-")
    job_arn = submit(accepted_entity)["jobArn"]
    # The job ends before its library is deleted; once the library is gone the job is gone with it.
    ctx.on_cleanup(_teardown(lambda: _await(
        lambda: bda.get_data_automation_library_ingestion_job(libraryArn=library_arn, jobArn=job_arn)["job"]["jobStatus"],
        lambda s: s in _DONE, "a terminal ingestion job status", 120.0,
    ), "ResourceNotFoundException"))
    assert re.fullmatch(arn_head + r"data-automation-library-ingestion-job/[a-zA-Z0-9-]{12,36}", job_arn), (
        f"the accepted job's ARN does not have the ingestion-job ARN form for this Region and account "
        f"({len(job_arn)} chars)"
    )
    status = _await(
        lambda: bda.get_data_automation_library_ingestion_job(libraryArn=library_arn, jobArn=job_arn)["job"]["jobStatus"],
        lambda s: s in _DONE, "a terminal ingestion job status", 120.0,
    )
    assert status == "COMPLETED", f"the ingestion job on the ACTIVE library ended {status!r}, expected 'COMPLETED'"
    stored = bda.get_data_automation_library_entity(
        libraryArn=library_arn, entityType="VOCABULARY", entityId=accepted_entity
    )["entity"]["vocabulary"]
    assert {p["text"] for p in stored["phrases"]} == {"laparoscopy", "endoscopy"}, (
        f"the accepted job stored phrases {stored['phrases']!r}"
    )

    deleting = bda.delete_data_automation_library(libraryArn=library_arn)
    assert deleting["status"] == "DELETING", (
        f"the delete answered status {deleting.get('status')!r}, expected 'DELETING'"
    )

    # The delete is under way: a read shows DELETING, a new job is refused and nothing of it is stored.
    seen = bda.get_data_automation_library(libraryArn=library_arn)["library"]["status"]
    assert seen == "DELETING", f"right after the delete the library read back status {seen!r}, expected 'DELETING'"
    refused_entity = ctx.unique_name("terms-b-")
    got = _refused(lambda: submit(refused_entity))
    assert got == (409, "ConflictException", "Library is not in ACTIVE status."), (
        f"a job on the DELETING library was refused with {got!r}"
    )
    absent = _refused(lambda: bda.get_data_automation_library_entity(
        libraryArn=library_arn, entityType="VOCABULARY", entityId=refused_entity))
    assert absent == (404, "ResourceNotFoundException", "The specified entity ID and entity type is not found."), (
        f"reading the refused job's entity on the DELETING library answered {absent!r}"
    )
    listed = _job_arns(bda, library_arn)
    assert listed == {job_arn}, (
        f"after the refusal the DELETING library lists {len(listed)} job(s), expected only the accepted one"
    )

    # Once the delete finishes the library is gone, and the same request is refused as not found.
    _await(lambda: _library_absent(bda, library_arn), bool, "library removal", 120.0)
    gone = _refused(lambda: submit(ctx.unique_name("terms-c-")))
    assert gone == (404, "ResourceNotFoundException", _GONE), (
        f"a job on the deleted library was refused with {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
