"""template-answer-moves-review-template-question-counts."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "template-answer-moves-review-template-question-counts"
GROUP = "review-templates"
SERVICES = ["wellarchitected"]

LENS = "wellarchitected"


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


def _template_questions(wa, arn):
    """Every answer row of the lens in the template, followed across NextToken."""
    rows, token = [], None
    while True:
        kw = {"TemplateArn": arn, "LensAlias": LENS, "MaxResults": 50}
        if token:
            kw["NextToken"] = token
        page = wa.list_review_template_answers(**kw)
        rows.extend(page["AnswerSummaries"])
        token = page.get("NextToken")
        if not token:
            return rows


def _counts_reach(ctx, wa, arn, answered, unanswered):
    """Poll GetReviewTemplate until its QuestionCounts read the wanted pair; raise naming the last."""
    deadline = time.monotonic() + max(20.0, min(90.0, ctx.time_left() - 30.0))
    while True:
        template = wa.get_review_template(TemplateArn=arn)["ReviewTemplate"]
        counts = template.get("QuestionCounts", {})
        got = (counts.get("ANSWERED", 0), counts.get("UNANSWERED", 0))
        if got == (answered, unanswered):
            return template
        if time.monotonic() > deadline:
            raise AssertionError(
                f"GetReviewTemplate QuestionCounts (ANSWERED, UNANSWERED) stayed {got!r}, "
                f"expected {(answered, unanswered)!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetReviewTemplate reports the template as created, and its QuestionCounts follow the
    template's own answers: one selected choice moves one question to ANSWERED and clearing it
    moves it back, with the total always the number of questions the lens lists.
    """
    wa = ctx.client("wellarchitected")
    name = ctx.unique_name("sim2real-tpl-counts-")
    description = "template whose answer totals are read back"
    notes = "notes kept on the template"

    arn = wa.create_review_template(
        TemplateName=name,
        Description=description,
        Lenses=[LENS],
        Notes=notes,
        Tags={"sim2real": CHECK},
        ClientRequestToken=str(uuid.uuid4()),
    )["TemplateArn"]
    ctx.on_cleanup(_teardown(
        lambda a=arn: wa.delete_review_template(TemplateArn=a, ClientRequestToken=str(uuid.uuid4())),
        "ResourceNotFoundException",
    ))
    arn_shape = (
        rf"^arn:aws[a-z-]*:wellarchitected:{re.escape(ctx.region)}:{ctx.account}"
        r":review-template/[a-f0-9]{32}$"
    )
    assert re.match(arn_shape, arn), f"CreateReviewTemplate returned an ARN of the wrong shape: {arn!r}"

    questions = _template_questions(wa, arn)
    total = len(questions)
    assert total > 0, f"the {LENS} lens listed no questions in the new template: {questions!r}"

    template = _counts_reach(ctx, wa, arn, 0, total)
    assert template["TemplateArn"] == arn, "GetReviewTemplate returned a TemplateArn other than the created one"
    echoed = (template.get("TemplateName"), template.get("Description"), template.get("Notes"))
    assert echoed == (name, description, notes), (
        f"GetReviewTemplate echoed (name, description, notes) {echoed!r}, "
        f"expected {(name, description, notes)!r}"
    )
    assert template.get("Lenses") == [LENS], f"GetReviewTemplate Lenses were {template.get('Lenses')!r}"
    assert template.get("Owner") == ctx.account, "GetReviewTemplate Owner is not the caller's account"
    assert template.get("Tags") == {"sim2real": CHECK}, f"GetReviewTemplate Tags were {template.get('Tags')!r}"

    target = questions[0]
    choice = target["Choices"][0]["ChoiceId"]
    answered = wa.update_review_template_answer(
        TemplateArn=arn, LensAlias=LENS, QuestionId=target["QuestionId"], SelectedChoices=[choice],
    )["Answer"]
    assert answered.get("SelectedChoices") == [choice], (
        f"UpdateReviewTemplateAnswer recorded choices {answered.get('SelectedChoices')!r}, expected {[choice]!r}"
    )
    _counts_reach(ctx, wa, arn, 1, total - 1)

    wa.update_review_template_answer(
        TemplateArn=arn, LensAlias=LENS, QuestionId=target["QuestionId"], SelectedChoices=[],
    )
    _counts_reach(ctx, wa, arn, 0, total)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
