"""start-resource-scan-deleted-analyzer-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-resource-scan-deleted-analyzer-rejected"
GROUP = "lifecycle"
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


def _refused(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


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


def _served(aa, analyzer_arn: str, resource_arn: str, budget_s: float = 90.0) -> dict:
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


def _scan_refused_after_delete(aa, analyzer_arn: str, resource_arn: str, attempts: int = 10):
    """Repeat the scan, backing off, until the deleted analyzer refuses it; return (code, message)."""
    delay = 1.0
    for _ in range(attempts):
        try:
            aa.start_resource_scan(analyzerArn=analyzer_arn, resourceArn=resource_arn)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"StartResourceScan through the deleted analyzer still succeeded after {attempts} tries")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
    "resource:account-singleton:accessanalyzer-account-analyzer",
)
def run(ctx) -> None:
    """StartResourceScan's not-found is about the analyzer, not the resource: a live analyzer
    accepts a scan of a queue ARN that names nothing, and once the analyzer is deleted the scan
    it served is refused with ResourceNotFoundException 'Analyzer not found'.
    """
    aa = ctx.client("accessanalyzer")
    sqs = ctx.client("sqs")
    analyzer_name = ctx.unique_name("sim2real-behav-aa-dead-")
    queue_name = ctx.unique_name("sim2real-behav-aa-deadq-")

    analyzer_arn = aa.create_analyzer(
        analyzerName=analyzer_name, type="ACCOUNT", tags={"sim2real": CHECK}
    )["arn"]
    ctx.on_cleanup(_teardown(lambda: aa.delete_analyzer(analyzerName=analyzer_name), "ResourceNotFoundException"))

    queue_url = sqs.create_queue(QueueName=queue_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    _wait_active(aa, analyzer_name)

    # Positive control: the live analyzer scans the queue and serves the result.
    aa.start_resource_scan(analyzerArn=analyzer_arn, resourceArn=queue_arn)
    resource = _served(aa, analyzer_arn, queue_arn)
    assert resource["resourceArn"] == queue_arn, (
        f"GetAnalyzedResource answered for {resource['resourceArn']!r}, not the scanned queue"
    )

    # Legal neighbour: a well-formed queue ARN in this account that names no queue is accepted,
    # and the not-found surfaces only on the analyzed-resource read.
    absent_arn = f"{queue_arn}-absent"
    aa.start_resource_scan(analyzerArn=analyzer_arn, resourceArn=absent_arn)
    absent = _refused(lambda: aa.get_analyzed_resource(analyzerArn=analyzer_arn, resourceArn=absent_arn))
    assert absent == ("ResourceNotFoundException", "Resource not found"), (
        f"analyzed-resource read of a queue that does not exist: expected "
        f"(ResourceNotFoundException, 'Resource not found'), got {absent!r}"
    )

    aa.delete_analyzer(analyzerName=analyzer_name)
    gone = _refused(lambda: aa.get_analyzer(analyzerName=analyzer_name))
    assert gone == ("ResourceNotFoundException", "Analyzer not found"), (
        f"GetAnalyzer after DeleteAnalyzer: expected (ResourceNotFoundException, 'Analyzer not found'), got {gone!r}"
    )

    got = _scan_refused_after_delete(aa, analyzer_arn, queue_arn)
    assert got == ("ResourceNotFoundException", "Analyzer not found"), (
        f"scan through the deleted analyzer: expected (ResourceNotFoundException, 'Analyzer not found'), got {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
