"""describe-automation-executions-lists-new-runs-once-across-pages."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-automation-executions-lists-new-runs-once-across-pages"
GROUP = "pagination"
SERVICES = ["ssm"]

_TERMINAL = {"Success", "Failed", "Cancelled", "TimedOut", "CompletedWithFailure"}


def _runbook() -> str:
    """A one-step runbook that pauses briefly and succeeds."""
    return json.dumps(
        {
            "schemaVersion": "0.3",
            "description": "A single short pause.",
            "mainSteps": [
                {"name": "pause", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}}
            ],
        }
    )


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listing(ssm, filters: list[dict], page_size: int) -> tuple[list[dict], int]:
    """Every execution DescribeAutomationExecutions returns for ``filters``, and the page count."""
    rows: list[dict] = []
    pages = 0
    token = None
    for _ in range(20):
        kwargs = {"Filters": filters, "MaxResults": page_size}
        if token:
            kwargs["NextToken"] = token
        page = ssm.describe_automation_executions(**kwargs)
        pages += 1
        rows.extend(page["AutomationExecutionMetadataList"])
        token = page.get("NextToken")
        if not token:
            return rows, pages
    raise AssertionError("DescribeAutomationExecutions kept issuing tokens past 20 pages")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Two runs just started from a new runbook are listed by DescribeAutomationExecutions under a
    DocumentNamePrefix filter, each exactly once across one-per-page paging, with their final status.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_DescribeAutomationExecutions.html
    """
    ssm = ctx.client("ssm")
    doc = ctx.unique_name("sim2real-runlist-")
    ssm.create_document(
        Name=doc,
        Content=_runbook(),
        DocumentType="Automation",
        DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))

    started = [
        ssm.start_automation_execution(DocumentName=doc)["AutomationExecutionId"]
        for _ in range(2)
    ]
    assert len(set(started)) == 2, f"two starts returned the ids {started!r}"

    by_prefix = [{"Key": "DocumentNamePrefix", "Values": [doc]}]
    budget = min(240.0, ctx.time_left() - 30)
    deadline = time.monotonic() + budget
    while True:
        rows, pages = _listing(ssm, by_prefix, 1)
        final = {r["AutomationExecutionId"]: r["AutomationExecutionStatus"] for r in rows}
        if set(started) <= set(final) and all(final[e] in _TERMINAL for e in started):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"after {budget:.0f}s the prefix listing held {final!r}")
        time.sleep(2)

    ids = [r["AutomationExecutionId"] for r in rows]
    assert sorted(ids) == sorted(started), (
        f"the prefix listing returned {len(ids)} executions {ids!r}, expected exactly {started!r}"
    )
    assert pages >= 2, f"two executions at MaxResults=1 came back in {pages} page(s)"
    assert {final[e] for e in started} == {"Success"}, f"final statuses were {final!r}"
    assert {r["DocumentName"] for r in rows} == {doc}, (
        f"listed executions name documents {sorted({r['DocumentName'] for r in rows})!r}"
    )

    # An ExecutionId filter narrows the same listing to the one run it names.
    only, _ = _listing(ssm, [{"Key": "ExecutionId", "Values": [started[1]]}], 10)
    assert [r["AutomationExecutionId"] for r in only] == [started[1]], (
        f"the ExecutionId filter returned {[r['AutomationExecutionId'] for r in only]!r}"
    )

    # A status filter that no finished run matches lists none of them.
    running, _ = _listing(
        ssm,
        by_prefix + [{"Key": "ExecutionStatus", "Values": ["InProgress"]}],
        10,
    )
    assert running == [], f"InProgress filter still listed finished runs: {running!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
