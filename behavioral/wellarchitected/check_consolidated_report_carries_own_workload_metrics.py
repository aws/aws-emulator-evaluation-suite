"""consolidated-report-carries-own-workload-metrics."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "consolidated-report-carries-own-workload-metrics"
GROUP = "reports"
SERVICES = ["wellarchitected"]

_LENS = "wellarchitected"
_ID_RE = re.compile(r"^[0-9a-f]{32}$")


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


def _report_metrics(wa) -> list:
    """Every metric of the JSON consolidated report, all pages followed."""
    metrics: list = []
    kwargs = {"Format": "JSON", "MaxResults": 15}
    for _ in range(50):
        page = wa.get_consolidated_report(**kwargs)
        metrics.extend(page.get("Metrics", []))
        token = page.get("NextToken")
        if not token:
            return metrics
        kwargs["NextToken"] = token
    raise AssertionError("the consolidated report kept returning NextToken after 50 pages")


def _poll_report(ctx, wa, want, what):
    """Re-read the report until ``want(metrics)`` returns a value, within the check's time."""
    deadline = time.monotonic() + max(30.0, min(180.0, ctx.time_left() - 60.0))
    while True:
        found = want(_report_metrics(wa))
        if found is not None:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"the consolidated report never showed {what}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The JSON consolidated report carries a WORKLOAD metric for a new workload, with its ARN,
    name and per-lens risk counts equal to the lens review's, and drops it once it is deleted.

    Reference: https://docs.aws.amazon.com/wellarchitected/latest/APIReference/API_GetConsolidatedReport.html
    """
    wa = ctx.client("wellarchitected")
    name = ctx.unique_name("sim2real-behav-wa-")

    created = wa.create_workload(
        WorkloadName=name,
        Description="Workload counted in the consolidated report",
        Environment="PREPRODUCTION",
        Lenses=[_LENS],
        AwsRegions=[ctx.region],
        ReviewOwner="Jane Doe",
        ClientRequestToken=str(uuid.uuid4()),
        Tags={"sim2real": CHECK},
    )
    workload_id = created["WorkloadId"]
    ctx.on_cleanup(_teardown(
        lambda wid=workload_id: wa.delete_workload(
            WorkloadId=wid, ClientRequestToken=str(uuid.uuid4())),
        "ResourceNotFoundException",
    ))
    assert _ID_RE.match(workload_id), f"WorkloadId {workload_id!r} is not 32 lowercase hex digits"
    workload_arn = created["WorkloadArn"]
    assert workload_arn == (
        f"arn:aws:wellarchitected:{ctx.region}:{ctx.account}:workload/{workload_id}"
    ), f"WorkloadArn {workload_arn!r} does not name the new workload in this account and Region"

    review = wa.get_lens_review(WorkloadId=workload_id, LensAlias=_LENS)["LensReview"]
    review_risks = review["RiskCounts"]
    assert review_risks.get("UNANSWERED", 0) > 0, (
        f"a fresh lens review should leave questions unanswered, got {review_risks!r}"
    )

    mine = _poll_report(
        ctx, wa,
        lambda metrics: next((m for m in metrics if m.get("WorkloadId") == workload_id), None),
        f"a metric for workload {workload_id}",
    )
    assert mine.get("MetricType") == "WORKLOAD", f"MetricType was {mine.get('MetricType')!r}"
    assert mine.get("WorkloadName") == name, f"WorkloadName was {mine.get('WorkloadName')!r}"
    assert mine.get("WorkloadArn") == workload_arn, (
        f"the metric's WorkloadArn {mine.get('WorkloadArn')!r} differs from the created one"
    )
    lenses = mine.get("Lenses", [])
    assert len(lenses) == 1, f"one lens is applied, but the metric lists {len(lenses)} lenses"
    assert mine.get("LensesAppliedCount") == 1, (
        f"LensesAppliedCount was {mine.get('LensesAppliedCount')!r}, expected 1"
    )
    assert lenses[0].get("LensArn") == review["LensArn"], (
        f"the metric's LensArn {lenses[0].get('LensArn')!r} is not the review's {review['LensArn']!r}"
    )
    lens_risks = {k: v for k, v in lenses[0].get("RiskCounts", {}).items() if v}
    want_risks = {k: v for k, v in review_risks.items() if v}
    assert lens_risks == want_risks, (
        f"the report's lens risk counts {lens_risks!r} differ from the lens review's {want_risks!r}"
    )

    wa.delete_workload(WorkloadId=workload_id, ClientRequestToken=str(uuid.uuid4()))
    _poll_report(
        ctx, wa,
        lambda metrics: True if all(m.get("WorkloadId") != workload_id for m in metrics) else None,
        f"workload {workload_id} gone after its deletion",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
