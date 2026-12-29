"""ingestion-job-entity-id-over-128-chars-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ingestion-job-entity-id-over-128-chars-rejected"
GROUP = "validation"
SERVICES = ["bedrock-data-automation"]

_TERMINAL = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED")


def _assert_arn(ctx, arn: str, resource: str) -> None:
    """Fail unless ``arn`` is this account's and Region's ARN of a ``resource`` with a 12-36 character id."""
    pattern = rf"arn:aws:bedrock:{re.escape(ctx.region)}:{re.escape(ctx.account)}:{resource}/[a-zA-Z0-9-]{{12,36}}"
    assert re.fullmatch(pattern, arn), f"{resource} ARN {arn!r} does not match {pattern!r}"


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


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    return time.monotonic() + budget


def _job_status(bda, library_arn: str, job_arn: str) -> str:
    return bda.get_data_automation_library_ingestion_job(libraryArn=library_arn, jobArn=job_arn)["job"][
        "jobStatus"
    ]


def _wait_job(ctx, bda, library_arn: str, job_arn: str) -> str:
    """Poll the job until it reaches a terminal status; raise if it never does."""
    deadline = _deadline(ctx, 240.0)
    status = _job_status(bda, library_arn, job_arn)
    while status not in _TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError(f"ingestion job still {status!r} when its wait ran out")
        time.sleep(2.0)
        status = _job_status(bda, library_arn, job_arn)
    return status


def _delete_library(ctx, bda, library_arn: str) -> None:
    bda.delete_data_automation_library(libraryArn=library_arn)
    deadline = _deadline(ctx, 120.0)
    while True:
        try:
            bda.get_data_automation_library(libraryArn=library_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("library still readable after its delete")
        time.sleep(2.0)


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _upsert(bda, library_arn: str, bucket: str, entity_id: str, phrase: str) -> dict:
    return bda.invoke_data_automation_library_ingestion_job(
        libraryArn=library_arn,
        entityType="VOCABULARY",
        operationType="UPSERT",
        inputConfiguration={
            "inlinePayload": {
                "upsertEntitiesInfo": [
                    {"vocabulary": {"entityId": entity_id, "language": "EN", "phrases": [{"text": phrase}]}}
                ]
            }
        },
        outputConfiguration={"s3Uri": f"s3://{bucket}/ingest/"},
    )


def _listed_ids(bda, library_arn: str) -> set:
    ids: set = set()
    kwargs = {"libraryArn": library_arn, "entityType": "VOCABULARY"}
    for _ in range(20):
        page = bda.list_data_automation_library_entities(**kwargs)
        ids.update(e["vocabulary"]["entityId"] for e in page.get("entities", []))
        token = page.get("nextToken")
        if not token:
            return ids
        kwargs["nextToken"] = token
    raise AssertionError("entity listing did not end within 20 pages")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A vocabulary entity id of exactly 128 characters is ingested and read back whole, while an id
    of 129 characters is refused at once with a length validation error and never becomes an entity.
    """
    bda = ctx.client("bedrock-data-automation")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-bda-eid-").lower().replace("_", "-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    library_arn = bda.create_data_automation_library(
        libraryName=ctx.unique_name("sim2real-bda-eid-"),
        tags=[{"key": "sim2real", "value": CHECK}],
    )["libraryArn"]
    ctx.on_cleanup(_teardown(lambda: _delete_library(ctx, bda, library_arn), "ResourceNotFoundException"))
    _assert_arn(ctx, library_arn, "data-automation-library")

    stem = ctx.unique_name("eid-").replace("_", "-")
    at_limit = stem + "x" * (128 - len(stem))
    over_limit = stem + "y" * (129 - len(stem))
    assert len(at_limit) == 128 and len(over_limit) == 129, (
        f"built ids of {len(at_limit)} and {len(over_limit)} characters, expected 128 and 129"
    )

    job_arn = _upsert(bda, library_arn, bucket, at_limit, "acetaminophen")["jobArn"]
    ctx.on_cleanup(lambda: _wait_job(ctx, bda, library_arn, job_arn))
    _assert_arn(ctx, job_arn, "data-automation-library-ingestion-job")
    status = _wait_job(ctx, bda, library_arn, job_arn)
    assert status == "COMPLETED", f"the job upserting a 128-character id ended {status!r}, expected 'COMPLETED'"

    entity = bda.get_data_automation_library_entity(
        libraryArn=library_arn, entityType="VOCABULARY", entityId=at_limit
    )["entity"]["vocabulary"]
    assert entity["entityId"] == at_limit, f"entity read back with id {entity['entityId']!r}, expected {at_limit!r}"
    phrases = [p["text"] for p in entity["phrases"]]
    assert phrases == ["acetaminophen"], f"entity read back with phrases {phrases!r}, expected ['acetaminophen']"

    try:
        accepted = _upsert(bda, library_arn, bucket, over_limit, "ibuprofen")
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        stray = accepted["jobArn"]
        ctx.on_cleanup(lambda: _wait_job(ctx, bda, library_arn, stray))
        raise AssertionError(f"a 129-character entity id was accepted and started a job: {accepted!r}")
    assert refused == (
        "ValidationException",
        "1 validation error detected: Value at "
        "'inputConfiguration.inlinePayload.upsertEntitiesInfo.1.member.vocabulary.entityId' "
        "failed to satisfy constraint: Member must have length less than or equal to 128",
    ), f"a 129-character entity id was refused with {refused!r}"

    deadline = _deadline(ctx, 60.0)
    listed = _listed_ids(bda, library_arn)
    while at_limit not in listed and time.monotonic() < deadline:
        time.sleep(2.0)
        listed = _listed_ids(bda, library_arn)
    assert listed == {at_limit}, f"the library lists entity ids {sorted(listed)!r}, expected only the 128-character id"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
