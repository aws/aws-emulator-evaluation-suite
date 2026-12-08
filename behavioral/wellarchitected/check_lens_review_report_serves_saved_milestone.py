"""lens-review-report-serves-saved-milestone."""
from __future__ import annotations

import base64
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lens-review-report-serves-saved-milestone"
GROUP = "reports"
SERVICES = ["wellarchitected"]

_LENS = "wellarchitected"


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


def _milestone(wa, workload_id: str, name: str) -> int:
    """CreateMilestone, waiting out the brief lock a workload holds right after it is created."""
    for attempt in range(8):
        try:
            return wa.create_milestone(
                WorkloadId=workload_id, MilestoneName=name, ClientRequestToken=str(uuid.uuid4())
            )["MilestoneNumber"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 7:
                raise
            time.sleep(min(2.0 * (2 ** attempt), 16.0))
    raise AssertionError("CreateMilestone stayed in conflict after 8 attempts")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A lens review report requested for a saved milestone answers for that milestone: it echoes
    the milestone number GetMilestone reports, names the lens and carries a PDF.

    Reference: https://docs.aws.amazon.com/wellarchitected/latest/APIReference/API_GetLensReviewReport.html
    """
    wa = ctx.client("wellarchitected")
    name = ctx.unique_name("sim2real-behav-wa-")

    created = wa.create_workload(
        WorkloadName=name,
        Description="Workload whose milestone report is exported",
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

    number = _milestone(wa, workload_id, "baseline review")
    assert number == 1, f"the first milestone was numbered {number!r}, expected 1"
    saved = wa.get_milestone(WorkloadId=workload_id, MilestoneNumber=number)
    assert saved["Milestone"]["MilestoneName"] == "baseline review", (
        f"GetMilestone returned name {saved['Milestone'].get('MilestoneName')!r}"
    )

    current = wa.get_lens_review_report(WorkloadId=workload_id, LensAlias=_LENS)
    assert "MilestoneNumber" not in current, (
        f"a report of the live review carried MilestoneNumber {current.get('MilestoneNumber')!r}"
    )

    frozen = wa.get_lens_review_report(
        WorkloadId=workload_id, LensAlias=_LENS, MilestoneNumber=number
    )
    assert frozen["WorkloadId"] == workload_id, f"report WorkloadId was {frozen['WorkloadId']!r}"
    assert frozen.get("MilestoneNumber") == saved["Milestone"]["MilestoneNumber"], (
        f"report MilestoneNumber {frozen.get('MilestoneNumber')!r} differs from the saved "
        f"milestone's {saved['Milestone']['MilestoneNumber']!r}"
    )
    report = frozen["LensReviewReport"]
    assert report["LensAlias"] == _LENS, f"report LensAlias was {report.get('LensAlias')!r}"
    assert report["LensArn"] == current["LensReviewReport"]["LensArn"], (
        f"milestone report LensArn {report.get('LensArn')!r} differs from the live report's"
    )
    body = base64.b64decode(report["Base64String"], validate=True)
    assert body.startswith(b"%PDF-"), f"the milestone report starts {body[:8]!r}, not a PDF header"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
