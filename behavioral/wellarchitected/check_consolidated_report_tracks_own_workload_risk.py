"""consolidated-report-tracks-own-workload-risk."""
from __future__ import annotations

import base64
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'consolidated-report-tracks-own-workload-risk'
GROUP = 'reports'
SERVICES = ['wellarchitected']

_LENS = "wellarchitected"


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


def _own_metric(wa, workload_id):
    """The JSON consolidated report's entry for ``workload_id``, paging the whole report."""
    token = None
    while True:
        kw = {"Format": "JSON", "MaxResults": 15}
        if token:
            kw["NextToken"] = token
        page = wa.get_consolidated_report(**kw)
        for metric in page.get("Metrics", []):
            if metric.get("WorkloadId") == workload_id:
                return metric
        token = page.get("NextToken")
        if not token:
            return None


def _poll(ctx, probe, what, *, floor_s=30.0):
    """Poll ``probe()`` until it returns a truthy value, within the check's remaining time."""
    deadline = time.monotonic() + max(floor_s, min(240.0, ctx.time_left() - 60.0))
    last = None
    while True:
        ok, last = probe()
        if ok:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last observation {last!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The consolidated report lists the account's own workload with the lens review's risk
    counts after an answer changes them, renders a PDF, and drops the workload once deleted.
    """
    wa = ctx.client("wellarchitected")
    name = ctx.unique_name("sim2real-behav-wa-consol-")
    created = wa.create_workload(
        WorkloadName=name,
        Description="Workload counted by the consolidated report",
        Environment="PREPRODUCTION",
        Lenses=[_LENS],
        AwsRegions=[ctx.region],
        ReviewOwner="owner@example.com",
        ClientRequestToken=str(uuid.uuid4()),
        Tags={"sim2real": CHECK},
    )
    wid = created["WorkloadId"]
    ctx.on_cleanup(_teardown(
        lambda w=wid: wa.delete_workload(WorkloadId=w, ClientRequestToken=str(uuid.uuid4())),
        "ResourceNotFoundException",
    ))
    assert len(wid) == 32 and all(c in "0123456789abcdef" for c in wid), (
        f"CreateWorkload returned WorkloadId {wid!r}, not 32 lowercase hex characters"
    )

    first = wa.list_answers(WorkloadId=wid, LensAlias=_LENS, MaxResults=1)["AnswerSummaries"][0]
    qid = first["QuestionId"]
    choice = first["Choices"][0]["ChoiceId"]
    answer = wa.update_answer(
        WorkloadId=wid, LensAlias=_LENS, QuestionId=qid, SelectedChoices=[choice]
    )["Answer"]
    risk = answer["Risk"]
    assert risk in ("HIGH", "MEDIUM", "NONE"), f"a selected choice left the answer at {risk!r}"

    def reviewed():
        lr = wa.get_lens_review(WorkloadId=wid, LensAlias=_LENS)["LensReview"]
        return lr["RiskCounts"].get(risk) == 1, lr

    review = _poll(ctx, reviewed, f"the lens review counting one {risk} answer")
    expected = {k: v for k, v in review["RiskCounts"].items() if v}

    def counted():
        metric = _own_metric(wa, wid)
        if metric is None:
            return False, None
        lenses = metric.get("Lenses", [])
        got = {k: v for k, v in (lenses[0].get("RiskCounts", {}) if lenses else {}).items() if v}
        return got == expected, metric

    metric = _poll(ctx, counted, "the consolidated report's lens risk counts matching the review")
    assert metric["WorkloadName"] == name, f"report names the workload {metric['WorkloadName']!r}"
    assert metric["WorkloadArn"] == created["WorkloadArn"], (
        f"report's WorkloadArn {metric['WorkloadArn']!r} differs from the one CreateWorkload returned"
    )
    assert metric["MetricType"] == "WORKLOAD", f"MetricType was {metric['MetricType']!r}"
    assert metric["LensesAppliedCount"] == 1, (
        f"LensesAppliedCount was {metric['LensesAppliedCount']!r} for a workload with one lens"
    )
    assert len(metric["Lenses"]) == 1 and metric["Lenses"][0]["LensArn"] == review["LensArn"], (
        f"report lenses {[x.get('LensArn') for x in metric['Lenses']]!r}, expected the review's lens"
    )
    workload_counts = {k: v for k, v in metric["RiskCounts"].items() if v}
    assert workload_counts == expected, (
        f"workload RiskCounts {metric['RiskCounts']!r} differ from the lens review's {expected!r}"
    )

    pdf = wa.get_consolidated_report(Format="PDF")
    assert "Metrics" not in pdf, f"a PDF report also returned Metrics: {list(pdf)!r}"
    assert base64.b64decode(pdf["Base64String"])[:5] == b"%PDF-", (
        f"the PDF report's Base64String decodes to {base64.b64decode(pdf['Base64String'])[:16]!r}"
    )

    wa.delete_workload(WorkloadId=wid, ClientRequestToken=str(uuid.uuid4()))
    _poll(ctx, lambda: (_own_metric(wa, wid) is None, wid),
          "the deleted workload leaving the consolidated report")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
