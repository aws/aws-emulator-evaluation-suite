"""review-template-upgrade-of-current-lens-keeps-review."""
from __future__ import annotations

import json
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "review-template-upgrade-of-current-lens-keeps-review"
GROUP = "review-templates"
SERVICES = ["wellarchitected"]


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
        "description": "Lens kept at its only published version.",
        "pillars": [{
            "id": "steadypillar",
            "name": "Steady Pillar",
            "questions": [{
                "id": q,
                "title": f"Is {q} steady?",
                "description": f"Asks whether {q} is steady.",
                "choices": [
                    {"id": f"{q}_steady", "title": "Steady",
                     "helpfulResource": {"displayText": "What steady means."},
                     "improvementPlan": {"displayText": "Make it steady."}},
                    {"id": f"{q}_shaky", "title": "Shaky",
                     "helpfulResource": {"displayText": "What shaky means."},
                     "improvementPlan": {"displayText": "Reduce the shaking."}},
                ],
                "riskRules": [
                    {"condition": f"{q}_steady", "risk": "NO_RISK"},
                    {"condition": "default", "risk": "HIGH_RISK"},
                ],
            } for q in ("qsteady", "qopen")],
        }],
    })


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Upgrading a review template's lens that is already at its newest version is accepted and changes
    nothing: the review stays at that version with its recorded answer and notes.
    """
    wa = ctx.client("wellarchitected")

    lens_arn = wa.import_lens(
        JSONString=_lens(ctx.unique_name("sim2real-behav-rtsame-")),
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
        TemplateName=ctx.unique_name("sim2real-behav-rtsame-tpl-"),
        Description="Template whose lens has one version",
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

    wa.update_review_template_answer(
        TemplateArn=template_arn, LensAlias=lens_arn, QuestionId="qsteady",
        SelectedChoices=["qsteady_shaky"], Notes="recorded before the upgrade",
    )
    wa.update_review_template_lens_review(
        TemplateArn=template_arn, LensAlias=lens_arn, LensNotes="kept across the upgrade",
    )

    upgraded = wa.upgrade_review_template_lens_review(
        TemplateArn=template_arn, LensAlias=lens_arn, ClientRequestToken=str(uuid.uuid4()),
    )
    extra = sorted(k for k in upgraded if k != "ResponseMetadata")
    assert extra == [], f"the upgrade answered with members {extra!r}; its output is empty"

    review = wa.get_review_template_lens_review(
        TemplateArn=template_arn, LensAlias=lens_arn
    )["LensReview"]
    assert review["LensVersion"] == "1.0", (
        f"upgrading a current lens moved the review to LensVersion {review['LensVersion']!r}"
    )
    assert review["LensStatus"] == "CURRENT", (
        f"upgrading a current lens left LensStatus {review['LensStatus']!r}"
    )
    assert review.get("Notes") == "kept across the upgrade", (
        f"upgrading a current lens changed the lens notes to {review.get('Notes')!r}"
    )

    answer = wa.get_review_template_answer(
        TemplateArn=template_arn, LensAlias=lens_arn, QuestionId="qsteady"
    )["Answer"]
    assert answer["SelectedChoices"] == ["qsteady_shaky"], (
        f"upgrading a current lens changed the selection to {answer['SelectedChoices']!r}"
    )
    assert answer.get("Notes") == "recorded before the upgrade", (
        f"upgrading a current lens changed the answer notes to {answer.get('Notes')!r}"
    )
    untouched = wa.get_review_template_answer(
        TemplateArn=template_arn, LensAlias=lens_arn, QuestionId="qopen"
    )["Answer"]
    assert untouched["AnswerStatus"] == "UNANSWERED", (
        f"the question never answered reads AnswerStatus {untouched['AnswerStatus']!r}"
    )

    template = wa.get_review_template(TemplateArn=template_arn)["ReviewTemplate"]
    assert template["UpdateStatus"] == "CURRENT", (
        f"after a no-op upgrade the template reads UpdateStatus {template['UpdateStatus']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
