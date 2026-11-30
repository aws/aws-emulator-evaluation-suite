"""start-resource-scan-unused-access-analyzer-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-resource-scan-unused-access-analyzer-rejected"
GROUP = "validation"
SERVICES = ["accessanalyzer"]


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


def _refusal(fn):
    """(code, message, reason) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["Error"].get("Message"),
            exc.response.get("reason"),
        )
    raise AssertionError(f"expected StartResourceScan to be refused, but it returned {result!r}")


def _wait_active(aa, name: str, budget_s: float = 120.0) -> None:
    """Poll GetAnalyzer until the analyzer reports ACTIVE."""
    deadline = time.monotonic() + budget_s
    while True:
        status = aa.get_analyzer(analyzerName=name)["analyzer"]["status"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"analyzer stayed {status!r}, never ACTIVE within {budget_s}s")
        time.sleep(2)


def _analyzed(aa, analyzer_arn: str, resource_arn: str, budget_s: float = 90.0) -> dict:
    """Poll GetAnalyzedResource until the scanned resource is served."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return aa.get_analyzed_resource(analyzerArn=analyzer_arn, resourceArn=resource_arn)["resource"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the scanned queue was never served by GetAnalyzedResource in {budget_s}s")
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
    "resource:account-singleton:accessanalyzer-account-analyzer",
)
def run(ctx) -> None:
    """An on-demand scan runs only through an external access analyzer: the same queue scans
    through an ACCOUNT analyzer and is refused as an invalid analyzer type through an
    ACCOUNT_UNUSED_ACCESS one, whose analyzed-resource read is refused the same way.
    """
    aa = ctx.client("accessanalyzer")
    sqs = ctx.client("sqs")
    external_name = ctx.unique_name("sim2real-behav-aa-ext-")
    unused_name = ctx.unique_name("sim2real-behav-aa-unu-")
    queue_name = ctx.unique_name("sim2real-behav-aa-scanq-")

    external_arn = aa.create_analyzer(
        analyzerName=external_name, type="ACCOUNT", tags={"sim2real": CHECK}
    )["arn"]
    ctx.on_cleanup(_teardown(lambda: aa.delete_analyzer(analyzerName=external_name), "ResourceNotFoundException"))
    unused_arn = aa.create_analyzer(
        analyzerName=unused_name, type="ACCOUNT_UNUSED_ACCESS", tags={"sim2real": CHECK}
    )["arn"]
    ctx.on_cleanup(_teardown(lambda: aa.delete_analyzer(analyzerName=unused_name), "ResourceNotFoundException"))

    queue_url = sqs.create_queue(QueueName=queue_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    _wait_active(aa, external_name)
    _wait_active(aa, unused_name)

    # Positive control: the external access analyzer scans the same queue and serves its result.
    aa.start_resource_scan(analyzerArn=external_arn, resourceArn=queue_arn)
    resource = _analyzed(aa, external_arn, queue_arn)
    assert resource["resourceArn"] == queue_arn, (
        f"GetAnalyzedResource answered for {resource['resourceArn']!r}, not the scanned queue"
    )
    assert resource["resourceType"] == "AWS::SQS::Queue", (
        f"scanned queue reported resourceType {resource['resourceType']!r}, expected 'AWS::SQS::Queue'"
    )
    assert resource["isPublic"] is False, f"a queue with no policy reported isPublic={resource['isPublic']!r}"

    got = _refusal(lambda: aa.start_resource_scan(analyzerArn=unused_arn, resourceArn=queue_arn))
    assert got == ("ValidationException", "Invalid analyzer type", "FIELD_VALIDATION_FAILED"), (
        f"scan through an unused-access analyzer: expected (ValidationException, 'Invalid analyzer type', "
        f"FIELD_VALIDATION_FAILED), got {got!r}"
    )

    # The refused analyzer holds no analyzed-resource record: its read is refused for the same type.
    read = _refusal(lambda: aa.get_analyzed_resource(analyzerArn=unused_arn, resourceArn=queue_arn))
    assert read == ("ValidationException", "Invalid analyzer type", "FIELD_VALIDATION_FAILED"), (
        f"analyzed-resource read through an unused-access analyzer: expected (ValidationException, "
        f"'Invalid analyzer type', FIELD_VALIDATION_FAILED), got {read!r}"
    )

    # The refusal left the unused-access analyzer itself intact and ACTIVE.
    after = aa.get_analyzer(analyzerName=unused_name)["analyzer"]
    assert (after["type"], after["status"]) == ("ACCOUNT_UNUSED_ACCESS", "ACTIVE"), (
        f"unused-access analyzer after the refused scan: type/status {(after['type'], after['status'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
