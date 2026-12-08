"""review-template-lens-upgrade-carries-answers-forward."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "review-template-lens-upgrade-carries-answers-forward"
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


def _wait_for(ctx, read, ok, what, floor_s=20.0, cap_s=180.0):
    """Read until ok(value) holds; raises naming the last value when the window closes."""
    deadline = time.monotonic() + min(cap_s, max(floor_s, ctx.time_left() - 60.0))
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} before the poll deadline; last read {value!r}")
        time.sleep(1.5)


def _lens_document(name, question_ids):
    """One pillar; each question offers two choices."""
    questions = [
        {
            "id": qid,
            "title": f"Is {qid} in place?",
            "description": f"Checks whether {qid} is in place.",
            "choices": [
                {"id": f"{qid}_yes", "title": "In place",
                 "helpfulResource": {"displayText": "Describes the practice."},
                 "improvementPlan": {"displayText": "Put the practice in place."}},
                {"id": f"{qid}_partly", "title": "Partly in place",
                 "helpfulResource": {"displayText": "Describes the partial practice."},
                 "improvementPlan": {"displayText": "Complete the practice."}},
            ],
            "riskRules": [
                {"condition": f"{qid}_yes", "risk": "NO_RISK"},
                {"condition": "default", "risk": "HIGH_RISK"},
            ],
        }
        for qid in question_ids
    ]
    return json.dumps({
        "schemaVersion": "2021-11-01",
        "name": name,
        "description": "Lens whose questions a review template answers.",
        "pillars": [{"id": "upgradepillar", "name": "Upgrade Pillar", "questions": questions}],
    })


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Upgrading a review template's custom lens to a new major version moves its lens review to that
    version, keeps the answer recorded under the old version and adds the new question unanswered.
    """
    wa = ctx.client("wellarchitected")
    lens_name = ctx.unique_name("sim2real-behav-rtupg-")

    lens_arn = wa.import_lens(
        JSONString=_lens_document(lens_name, ["qkept", "qidle"]),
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
        TemplateName=ctx.unique_name("sim2real-behav-rtupg-tpl-"),
        Description="Template whose custom lens is upgraded",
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
        TemplateArn=template_arn, LensAlias=lens_arn, QuestionId="qkept",
        SelectedChoices=["qkept_yes"], Notes="answered under version 1.0",
    )

    wa.import_lens(
        LensAlias=lens_arn,
        JSONString=_lens_document(lens_name, ["qkept", "qidle", "qadded"]),
        ClientRequestToken=str(uuid.uuid4()),
    )
    wa.create_lens_version(
        LensAlias=lens_arn, LensVersion="2.0", IsMajorVersion=True,
        ClientRequestToken=str(uuid.uuid4()),
    )
    stale = _wait_for(
        ctx,
        lambda: wa.get_review_template(TemplateArn=template_arn)["ReviewTemplate"],
        lambda t: t.get("UpdateStatus") == "LENS_NOT_CURRENT",
        "publishing major version 2.0 never marked the template LENS_NOT_CURRENT",
    )
    # The framework lens joins every review template, even one created naming only a custom lens.
    assert sorted(stale["Lenses"]) == sorted(["wellarchitected", lens_arn]), (
        f"the template's lenses read {stale['Lenses']!r}"
    )

    wa.upgrade_review_template_lens_review(
        TemplateArn=template_arn, LensAlias=lens_arn, ClientRequestToken=str(uuid.uuid4()),
    )

    review = _wait_for(
        ctx,
        lambda: wa.get_review_template_lens_review(
            TemplateArn=template_arn, LensAlias=lens_arn
        )["LensReview"],
        lambda r: r.get("LensVersion") == "2.0",
        "the upgraded lens review never reported LensVersion 2.0",
    )
    assert review["LensStatus"] == "CURRENT", (
        f"the upgraded lens review reads LensStatus {review['LensStatus']!r}, expected CURRENT"
    )
    assert review["QuestionCounts"] == {"ANSWERED": 1, "UNANSWERED": 2}, (
        f"after the upgrade the review counts {review['QuestionCounts']!r}; version 2.0 has three "
        f"questions of which one was answered under 1.0"
    )

    kept = wa.get_review_template_answer(
        TemplateArn=template_arn, LensAlias=lens_arn, QuestionId="qkept"
    )
    assert kept["TemplateArn"] == template_arn, f"answer names template {kept['TemplateArn']!r}"
    assert kept["LensAlias"] == lens_arn, f"answer names lens {kept['LensAlias']!r}"
    answer = kept["Answer"]
    assert answer["SelectedChoices"] == ["qkept_yes"], (
        f"the upgrade changed the recorded selection to {answer['SelectedChoices']!r}"
    )
    assert answer["Notes"] == "answered under version 1.0", (
        f"the upgrade changed the recorded notes to {answer.get('Notes')!r}"
    )
    assert answer["AnswerStatus"] == "ANSWERED", (
        f"the kept question reads AnswerStatus {answer['AnswerStatus']!r}"
    )

    added = wa.get_review_template_answer(
        TemplateArn=template_arn, LensAlias=lens_arn, QuestionId="qadded"
    )["Answer"]
    assert added["AnswerStatus"] == "UNANSWERED", (
        f"the question version 2.0 added reads AnswerStatus {added['AnswerStatus']!r}"
    )
    assert added["SelectedChoices"] == [], (
        f"the question version 2.0 added arrived with selection {added['SelectedChoices']!r}"
    )
    assert sorted(c["ChoiceId"] for c in added["Choices"]) == ["qadded_partly", "qadded_yes"], (
        f"the added question offers choices {[c['ChoiceId'] for c in added['Choices']]!r}"
    )

    current = wa.get_review_template(TemplateArn=template_arn)["ReviewTemplate"]
    assert current["UpdateStatus"] == "CURRENT", (
        f"after the upgrade the template reads UpdateStatus {current['UpdateStatus']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
