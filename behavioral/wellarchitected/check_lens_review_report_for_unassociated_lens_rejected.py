"""lens-review-report-for-unassociated-lens-rejected."""
from __future__ import annotations

import base64
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lens-review-report-for-unassociated-lens-rejected"
GROUP = "reports"
SERVICES = ["wellarchitected"]

_BASE_LENS = "wellarchitected"
_ADDED_LENS = "serverless"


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _associate(wa, workload_id: str, alias: str) -> None:
    """AssociateLenses, waiting out the brief lock a workload holds after a structural change."""
    for attempt in range(8):
        try:
            wa.associate_lenses(WorkloadId=workload_id, LensAliases=[alias])
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 7:
                raise
            time.sleep(min(2.0 * (2 ** attempt), 16.0))


def _pdf(report: dict) -> bytes:
    """The decoded report body."""
    return base64.b64decode(report["Base64String"], validate=True)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A lens review report for a lens the workload does not use is refused, and once that lens
    is associated the same request returns a PDF for it, beside the base lens's own report.

    Reference: https://docs.aws.amazon.com/wellarchitected/latest/APIReference/API_GetLensReviewReport.html
    """
    wa = ctx.client("wellarchitected")
    name = ctx.unique_name("sim2real-behav-wa-")

    created = wa.create_workload(
        WorkloadName=name,
        Description="Workload whose lens review reports are exported",
        Environment="PREPRODUCTION",
        Lenses=[_BASE_LENS],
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

    base = wa.get_lens_review_report(WorkloadId=workload_id, LensAlias=_BASE_LENS)
    assert base["WorkloadId"] == workload_id, f"report WorkloadId was {base['WorkloadId']!r}"
    assert base["LensReviewReport"]["LensAlias"] == _BASE_LENS, (
        f"base report LensAlias was {base['LensReviewReport'].get('LensAlias')!r}"
    )
    assert _pdf(base["LensReviewReport"]).startswith(b"%PDF-"), "the base report is not a PDF"

    code, message = _refusal(
        lambda: wa.get_lens_review_report(WorkloadId=workload_id, LensAlias=_ADDED_LENS)
    )
    assert code == "ValidationException", f"report for an unassociated lens gave {code!r}"
    head = "[Validation] No lens review for lens alias serverless was found in workload "
    assert message.startswith(head) and message.endswith("."), (
        f"refusal message was {message!r}, expected {head!r} + <workload id> + '.'"
    )
    assert message[len(head) : -1] == workload_id, (
        f"the refusal names workload {message[len(head) : -1]!r}, not the one requested"
    )

    aliases = {
        s["LensAlias"]
        for s in wa.list_lens_reviews(WorkloadId=workload_id)["LensReviewSummaries"]
    }
    assert aliases == {_BASE_LENS}, f"before association the workload reviews {sorted(aliases)!r}"

    _associate(wa, workload_id, _ADDED_LENS)
    added_review = wa.get_lens_review(WorkloadId=workload_id, LensAlias=_ADDED_LENS)["LensReview"]

    added = wa.get_lens_review_report(WorkloadId=workload_id, LensAlias=_ADDED_LENS)
    report = added["LensReviewReport"]
    assert added["WorkloadId"] == workload_id, f"report WorkloadId was {added['WorkloadId']!r}"
    assert report["LensAlias"] == _ADDED_LENS, f"report LensAlias was {report.get('LensAlias')!r}"
    assert report["LensArn"] == added_review["LensArn"], (
        f"report LensArn {report.get('LensArn')!r} is not the review's {added_review['LensArn']!r}"
    )
    assert report["LensArn"] != base["LensReviewReport"]["LensArn"], (
        "the added lens's report names the base lens's ARN"
    )
    assert _pdf(report).startswith(b"%PDF-"), "the added lens's report is not a PDF"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
