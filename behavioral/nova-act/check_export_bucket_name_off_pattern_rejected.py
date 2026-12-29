"""export-bucket-name-off-pattern-rejected."""
from __future__ import annotations

import time
import uuid

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "export-bucket-name-off-pattern-rejected"
GROUP = "validation"
SERVICES = ["nova-act"]
# Nova Act is offered only in US East (N. Virginia); the export bucket stays in the run's Region.
NOVA_REGION = "us-east-1"
BUCKET_PATTERN = "[a-z0-9][a-z0-9.-]*[a-z0-9]"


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


def _refusal(call):
    """The ``(code, message)`` a refused call answers; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _token() -> str:
    return f"{uuid.uuid4().hex}{uuid.uuid4().hex}"


def _definition_name(ctx, label: str) -> str:
    """A unique workflow definition name, within the 40-character limit."""
    name = ctx.unique_name(f"sim2real-nact-{label}-")
    assert len(name) <= 40, f"definition name {name!r} is longer than 40 characters"
    return name


def _delete_definition(nova, name: str, budget_s: float = 120.0) -> None:
    """Delete a workflow definition and wait until it reads as not found."""
    nova.delete_workflow_definition(workflowDefinitionName=name)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            nova.get_workflow_definition(workflowDefinitionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"workflow definition {name!r} still present {budget_s}s after delete")
        time.sleep(2)


def _read_definition(nova, name: str, attempts: int = 8):
    """GetWorkflowDefinition, retried while a just-created definition is not yet visible."""
    for attempt in range(attempts - 1):
        try:
            return nova.get_workflow_definition(workflowDefinitionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        time.sleep(min(2.0, 0.5 * 2**attempt))
    return nova.get_workflow_definition(workflowDefinitionName=name)


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object the bucket holds, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateWorkflowDefinition refuses an exportConfig bucket name with a trailing hyphen (off the
    bucket-name pattern) with ValidationException and stores nothing, and accepts the owned bucket.

    Reference: https://docs.aws.amazon.com/nova-act/latest/APIReference/API_CreateWorkflowDefinition.html
    """
    nova = ctx.client("nova-act", region=NOVA_REGION)
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-nact-exp-").lower()
    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    # The one break: a trailing hyphen, which the pattern's last character class excludes.
    off_pattern = f"{bucket}-"
    refused_name = _definition_name(ctx, "expbad")
    ctx.on_cleanup(_teardown(
        lambda n=refused_name: _delete_definition(nova, n),
        "ResourceNotFoundException",
    ))
    got = _refusal(lambda: nova.create_workflow_definition(
        name=refused_name,
        exportConfig={"s3BucketName": off_pattern, "s3KeyPrefix": "runs"},
        clientToken=_token(),
    ))
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'exportConfig.s3BucketName' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: {BUCKET_PATTERN}",
    )
    assert got == expected, f"off-pattern bucket {off_pattern!r}: expected {expected!r}, got {got!r}"

    absent = _refusal(lambda: nova.get_workflow_definition(workflowDefinitionName=refused_name))
    assert absent == ("ResourceNotFoundException", "Workflow definition not found"), (
        f"the refused definition should not exist; GetWorkflowDefinition answered {absent!r}"
    )

    # The legal neighbour: the same bucket name without the hyphen, owned by this account.
    accepted_name = _definition_name(ctx, "expok")
    created = nova.create_workflow_definition(
        name=accepted_name,
        exportConfig={"s3BucketName": bucket, "s3KeyPrefix": "runs"},
        clientToken=_token(),
    )
    ctx.on_cleanup(_teardown(
        lambda n=accepted_name: _delete_definition(nova, n),
        "ResourceNotFoundException",
    ))
    assert created["status"] == "ACTIVE", f"expected status 'ACTIVE', got {created['status']!r}"

    stored = _read_definition(nova, accepted_name)
    assert stored["name"] == accepted_name, f"GetWorkflowDefinition returned name {stored['name']!r}"
    assert stored.get("exportConfig") == {"s3BucketName": bucket, "s3KeyPrefix": "runs"}, (
        f"expected the stored exportConfig to name bucket {bucket!r} under prefix 'runs', "
        f"got {stored.get('exportConfig')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
