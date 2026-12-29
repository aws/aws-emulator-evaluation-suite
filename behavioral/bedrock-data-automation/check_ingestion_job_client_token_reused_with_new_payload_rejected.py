"""ingestion-job-client-token-reused-with-new-payload-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ingestion-job-client-token-reused-with-new-payload-rejected"
GROUP = "data-plane"
SERVICES = ["bedrock-data-automation"]

_DONE = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED")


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


def _library_absent(bda, arn: str) -> bool:
    try:
        bda.get_data_automation_library(libraryArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _drop_library(bda, arn: str) -> None:
    """Delete the library and wait until a read finds it gone."""
    try:
        bda.delete_data_automation_library(libraryArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _await(lambda: _library_absent(bda, arn), bool, "library removal", 120.0)


def _listed_jobs(bda, arn: str) -> set[str]:
    found: set[str] = set()
    request = {"libraryArn": arn}
    while True:
        page = bda.list_data_automation_library_ingestion_jobs(**request)
        found.update(j["jobArn"] for j in page["jobs"])
        if not page.get("nextToken"):
            return found
        request["nextToken"] = page["nextToken"]


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A clientToken already used for one ingestion job is refused with ValidationException when sent
    with a different payload and stores nothing; the same payload under a fresh token is ingested.
    """
    bda = ctx.client("bedrock-data-automation")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-bda-tok-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))

    library_arn = bda.create_data_automation_library(
        libraryName=ctx.unique_name("sim2real-tok-lib-"),
        tags=[{"key": "sim2real", "value": CHECK}],
    )["libraryArn"]
    ctx.on_cleanup(lambda: _drop_library(bda, library_arn))
    prefix = rf"arn:aws(|-cn|-iso|-iso-[a-z]|-us-gov):bedrock:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
    assert re.fullmatch(prefix + r"data-automation-library/[a-zA-Z0-9-]{12,36}", library_arn), (
        f"the library ARN returned on create is not of the library form for this Region and account "
        f"({len(library_arn)} chars)"
    )

    def job_arn_shaped(arn: str) -> None:
        assert re.fullmatch(prefix + r"data-automation-library-ingestion-job/[a-zA-Z0-9-]{12,36}", arn), (
            f"a returned job ARN is not of the ingestion-job form for this Region and account ({len(arn)} chars)"
        )

    jobs: list[str] = []

    def settle() -> None:
        for arn in jobs:
            _await(
                lambda arn=arn: bda.get_data_automation_library_ingestion_job(
                    libraryArn=library_arn, jobArn=arn)["job"]["jobStatus"],
                lambda s: s in _DONE, "a terminal ingestion job status", 120.0,
            )

    # Every job reaches a terminal status before its library is deleted.
    ctx.on_cleanup(settle)

    def submit(token: str, entity_id: str, phrase: str):
        return bda.invoke_data_automation_library_ingestion_job(
            libraryArn=library_arn,
            clientToken=token,
            entityType="VOCABULARY",
            operationType="UPSERT",
            inputConfiguration={
                "inlinePayload": {
                    "upsertEntitiesInfo": [
                        {"vocabulary": {"entityId": entity_id, "language": "EN", "phrases": [{"text": phrase}]}}
                    ]
                }
            },
            outputConfiguration={"s3Uri": f"s3://{bucket}/runs/"},
        )

    first_entity = ctx.unique_name("lexicon-a-")
    second_entity = ctx.unique_name("lexicon-b-")
    token = f"tok{uuid.uuid4().hex}"

    jobs.append(submit(token, first_entity, "thermocouple")["jobArn"])
    job_arn_shaped(jobs[0])
    settle()
    first = bda.get_data_automation_library_ingestion_job(libraryArn=library_arn, jobArn=jobs[0])["job"]
    assert first["jobStatus"] == "COMPLETED", f"the first job ended {first['jobStatus']!r}, expected 'COMPLETED'"

    got = _refused(lambda: submit(token, second_entity, "pyrometer"))
    assert got == (400, "ValidationException", "ClientToken already sent with different parameters."), (
        f"reusing the token with a new payload was refused with {got!r}"
    )
    missing = _refused(lambda: bda.get_data_automation_library_entity(
        libraryArn=library_arn, entityType="VOCABULARY", entityId=second_entity))
    assert missing == (404, "ResourceNotFoundException", "The specified entity ID and entity type is not found."), (
        f"reading the entity of the refused payload answered {missing!r}, expected not found"
    )

    # The legal neighbour: the identical payload under a fresh token is accepted and stored.
    jobs.append(submit(f"tok{uuid.uuid4().hex}", second_entity, "pyrometer")["jobArn"])
    job_arn_shaped(jobs[1])
    assert jobs[1] != jobs[0], "the fresh token was answered with the first job's ARN"
    settle()
    second = bda.get_data_automation_library_ingestion_job(libraryArn=library_arn, jobArn=jobs[1])["job"]
    assert second["jobStatus"] == "COMPLETED", f"the second job ended {second['jobStatus']!r}, expected 'COMPLETED'"
    stored = bda.get_data_automation_library_entity(
        libraryArn=library_arn, entityType="VOCABULARY", entityId=second_entity
    )["entity"]["vocabulary"]
    assert [p["text"] for p in stored["phrases"]] == ["pyrometer"], f"the stored phrases were {stored['phrases']!r}"

    listed = _listed_jobs(bda, library_arn)
    assert listed == set(jobs), f"the library lists {len(listed)} job(s), expected exactly the {len(jobs)} accepted"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
