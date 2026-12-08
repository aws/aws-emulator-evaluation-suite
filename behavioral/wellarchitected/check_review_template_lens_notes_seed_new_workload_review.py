"""review-template-lens-notes-seed-new-workload-review."""
from __future__ import annotations

import json
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "review-template-lens-notes-seed-new-workload-review"
GROUP = "review-templates"
SERVICES = ["wellarchitected"]

_PILLAR = "notespillar"
_LENS_NOTES = "Lens-level guidance recorded on the template."
_PILLAR_NOTES = "Pillar-level guidance recorded on the template."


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


def _lens(name):
    return json.dumps({
        "schemaVersion": "2021-11-01",
        "name": name,
        "description": "Lens whose template review carries notes.",
        "pillars": [{
            "id": _PILLAR,
            "name": "Notes Pillar",
            "questions": [{
                "id": "qnoted",
                "title": "Are notes kept?",
                "description": "Asks whether notes are kept.",
                "choices": [{
                    "id": "qnoted_kept", "title": "Kept",
                    "helpfulResource": {"displayText": "Why notes are kept."},
                    "improvementPlan": {"displayText": "Keep notes."},
                }],
                "riskRules": [
                    {"condition": "qnoted_kept", "risk": "NO_RISK"},
                    {"condition": "default", "risk": "HIGH_RISK"},
                ],
            }],
        }],
    })


def _pillar(review, pillar_id):
    found = [p for p in review["PillarReviewSummaries"] if p["PillarId"] == pillar_id]
    assert len(found) == 1, (
        f"expected one pillar {pillar_id!r}, the review lists "
        f"{[p['PillarId'] for p in review['PillarReviewSummaries']]!r}"
    )
    return found[0]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Lens and pillar notes written to a review template's lens review read back from it, and a
    workload created from the template starts its own lens review with those notes.
    """
    wa = ctx.client("wellarchitected")

    lens_arn = wa.import_lens(
        JSONString=_lens(ctx.unique_name("sim2real-behav-rtnote-")),
        ClientRequestToken=str(uuid.uuid4()),
        Tags={"sim2real": CHECK},
    )["LensArn"]
    ctx.on_cleanup(_teardown(
        lambda: wa.delete_lens(
            LensAlias=lens_arn, LensStatus="ALL", ClientRequestToken=str(uuid.uuid4())
        ),
        "ResourceNotFoundException",
    ))
    assert lens_arn.startswith(f"arn:aws:wellarchitected:{ctx.region}:{ctx.account}:lens/"), (
        f"ImportLens returned an ARN of an unexpected shape: {lens_arn!r}"
    )
    wa.create_lens_version(
        LensAlias=lens_arn, LensVersion="1.0", IsMajorVersion=True,
        ClientRequestToken=str(uuid.uuid4()),
    )

    template_arn = wa.create_review_template(
        TemplateName=ctx.unique_name("sim2real-behav-rtnote-tpl-"),
        Description="Template whose lens review carries notes",
        Lenses=[lens_arn],
        ClientRequestToken=str(uuid.uuid4()),
        Tags={"sim2real": CHECK},
    )["TemplateArn"]
    ctx.on_cleanup(_teardown(
        lambda: wa.delete_review_template(
            TemplateArn=template_arn, ClientRequestToken=str(uuid.uuid4())
        ),
        "ResourceNotFoundException",
    ))
    assert template_arn.startswith(
        f"arn:aws:wellarchitected:{ctx.region}:{ctx.account}:review-template/"
    ), f"CreateReviewTemplate returned an ARN of an unexpected shape: {template_arn!r}"

    blank = wa.get_review_template_lens_review(
        TemplateArn=template_arn, LensAlias=lens_arn
    )["LensReview"]
    assert not blank.get("Notes"), f"a new template lens review already has notes {blank['Notes']!r}"

    updated = wa.update_review_template_lens_review(
        TemplateArn=template_arn, LensAlias=lens_arn,
        LensNotes=_LENS_NOTES, PillarNotes={_PILLAR: _PILLAR_NOTES},
    )
    assert updated["TemplateArn"] == template_arn, (
        f"the update names template {updated['TemplateArn']!r}"
    )
    assert updated["LensReview"]["LensArn"] == lens_arn, (
        f"the update names lens {updated['LensReview'].get('LensArn')!r}"
    )

    stored = wa.get_review_template_lens_review(
        TemplateArn=template_arn, LensAlias=lens_arn
    )["LensReview"]
    assert stored["Notes"] == _LENS_NOTES, f"the template lens review reads notes {stored.get('Notes')!r}"
    assert _pillar(stored, _PILLAR).get("Notes") == _PILLAR_NOTES, (
        f"the template pillar reads notes {_pillar(stored, _PILLAR).get('Notes')!r}"
    )
    assert stored["LensVersion"] == "1.0", f"notes moved the lens version to {stored['LensVersion']!r}"

    wid = wa.create_workload(
        WorkloadName=ctx.unique_name("sim2real-behav-rtnote-wl-"),
        Description="Workload created from a template with notes",
        Environment="PREPRODUCTION",
        ReviewOwner="owner@example.com",
        Lenses=[],
        ReviewTemplateArns=[template_arn],
        AwsRegions=[ctx.region],
        ClientRequestToken=str(uuid.uuid4()),
        Tags={"sim2real": CHECK},
    )["WorkloadId"]
    ctx.on_cleanup(_teardown(
        lambda: wa.delete_workload(WorkloadId=wid, ClientRequestToken=str(uuid.uuid4())),
        "ResourceNotFoundException",
    ))

    seeded = wa.get_lens_review(WorkloadId=wid, LensAlias=lens_arn)["LensReview"]
    assert seeded.get("Notes") == _LENS_NOTES, (
        f"the workload's lens review starts with notes {seeded.get('Notes')!r}"
    )
    assert _pillar(seeded, _PILLAR).get("Notes") == _PILLAR_NOTES, (
        f"the workload's pillar starts with notes {_pillar(seeded, _PILLAR).get('Notes')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
