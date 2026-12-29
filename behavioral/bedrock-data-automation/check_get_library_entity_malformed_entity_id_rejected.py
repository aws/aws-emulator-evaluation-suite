"""get-library-entity-malformed-entity-id-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-library-entity-malformed-entity-id-rejected"
GROUP = "validation"
SERVICES = ["bedrock-data-automation"]

_PATTERN_MESSAGE = (
    "1 validation error detected: Value at 'entityId' failed to satisfy constraint: "
    "Member must satisfy regular expression pattern: [a-zA-Z0-9-_]+"
)
_NOT_FOUND_MESSAGE = "The specified entity ID and entity type is not found."


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _job_status(bda, library_arn: str, job_arn: str, budget_s: float) -> str:
    """Poll the ingestion job until it reaches a terminal status."""
    deadline = time.monotonic() + budget_s
    while True:
        status = bda.get_data_automation_library_ingestion_job(libraryArn=library_arn, jobArn=job_arn)["job"][
            "jobStatus"
        ]
        if status in ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"ingestion job still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetDataAutomationLibraryEntity refuses an entity id outside [a-zA-Z0-9-_]+ with a
    ValidationException, while the ingested id is served and an underscore id reads not-found.
    """
    bda = ctx.client("bedrock-data-automation")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-bda-ent-").lower()
    # us-east-1 is the one Region where CreateBucket refuses a LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    library_arn = bda.create_data_automation_library(
        libraryName=ctx.unique_name("sim2real-bda-ent-"), tags=[{"key": "sim2real", "value": CHECK}]
    )["libraryArn"]
    ctx.on_cleanup(
        _teardown(
            lambda a=library_arn: bda.delete_data_automation_library(libraryArn=a), "ResourceNotFoundException"
        )
    )
    arn_prefix = rf"arn:[^:]+:bedrock:{re.escape(ctx.region)}:{ctx.account}"
    assert re.fullmatch(rf"{arn_prefix}:data-automation-library/[a-zA-Z0-9-]{{12,36}}", library_arn), (
        f"library ARN {library_arn!r} is not of the data-automation-library form"
    )

    entity_id = ctx.unique_name("vocab-")
    job_arn = bda.invoke_data_automation_library_ingestion_job(
        libraryArn=library_arn,
        entityType="VOCABULARY",
        operationType="UPSERT",
        inputConfiguration={
            "inlinePayload": {
                "upsertEntitiesInfo": [
                    {
                        "vocabulary": {
                            "entityId": entity_id,
                            "language": "EN",
                            "phrases": [{"text": "tachycardia"}, {"text": "bradycardia"}],
                        }
                    }
                ]
            }
        },
        outputConfiguration={"s3Uri": f"s3://{bucket}/ingest/"},
    )["jobArn"]
    assert re.fullmatch(rf"{arn_prefix}:data-automation-library-ingestion-job/[a-zA-Z0-9-]{{12,36}}", job_arn), (
        f"ingestion job ARN {job_arn!r} is not of the data-automation-library-ingestion-job form"
    )
    left = ctx.time_left()
    left = 300.0 if left is None else left
    status = _job_status(bda, library_arn, job_arn, max(30.0, min(180.0, left - 90.0)))
    assert status == "COMPLETED", f"ingestion job ended {status!r}, expected 'COMPLETED'"

    served = bda.get_data_automation_library_entity(
        libraryArn=library_arn, entityType="VOCABULARY", entityId=entity_id
    )["entity"]["vocabulary"]
    phrases = sorted(p["text"] for p in served["phrases"])
    assert served["entityId"] == entity_id, f"served entity id {served['entityId']!r}, expected {entity_id!r}"
    assert phrases == ["bradycardia", "tachycardia"], f"served phrases {phrases!r}"

    malformed = _refusal(
        lambda: bda.get_data_automation_library_entity(
            libraryArn=library_arn, entityType="VOCABULARY", entityId=f"{entity_id}.v2"
        )
    )
    assert malformed == ("ValidationException", _PATTERN_MESSAGE), f"a dotted entity id was answered {malformed!r}"

    neighbour = _refusal(
        lambda: bda.get_data_automation_library_entity(
            libraryArn=library_arn, entityType="VOCABULARY", entityId=f"{entity_id}_v2"
        )
    )
    assert neighbour == ("ResourceNotFoundException", _NOT_FOUND_MESSAGE), (
        f"a well-formed unknown entity id was answered {neighbour!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
