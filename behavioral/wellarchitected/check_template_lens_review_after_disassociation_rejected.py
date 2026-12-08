"""template-lens-review-after-disassociation-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "template-lens-review-after-disassociation-rejected"
GROUP = "review-templates"
SERVICES = ["wellarchitected"]

BASE = "wellarchitected"
EXTRA = "serverless"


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


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _lenses_become(ctx, wa, arn, wanted):
    """Poll GetReviewTemplate until its Lenses equal ``wanted`` as a set; raise naming the last."""
    deadline = time.monotonic() + max(20.0, min(90.0, ctx.time_left() - 30.0))
    while True:
        lenses = wa.get_review_template(TemplateArn=arn)["ReviewTemplate"].get("Lenses", [])
        if set(lenses) == wanted:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"GetReviewTemplate Lenses stayed {sorted(lenses)!r}, expected {sorted(wanted)!r}")
        time.sleep(2)


def _assert_lens_review(wa, arn, alias):
    """GetReviewTemplateLensReview for ``alias`` names the template and lens, and its question
    counts are the sum of its pillars' counts."""
    out = wa.get_review_template_lens_review(TemplateArn=arn, LensAlias=alias)
    assert out["TemplateArn"] == arn, "GetReviewTemplateLensReview named another template ARN"
    review = out["LensReview"]
    assert review.get("LensAlias") == alias, f"lens review LensAlias was {review.get('LensAlias')!r}, expected {alias!r}"
    assert review.get("LensName"), f"lens review for {alias!r} carried no LensName: {review!r}"
    pillars = review.get("PillarReviewSummaries", [])
    assert pillars, f"lens review for {alias!r} listed no pillars"
    summed = {"ANSWERED": 0, "UNANSWERED": 0}
    for pillar in pillars:
        for key, value in pillar.get("QuestionCounts", {}).items():
            summed[key] = summed.get(key, 0) + value
    counts = {"ANSWERED": 0, "UNANSWERED": 0, **review.get("QuestionCounts", {})}
    assert counts == summed, f"lens {alias!r} QuestionCounts {counts!r} are not the pillar sum {summed!r}"
    assert counts["ANSWERED"] == 0 and counts["UNANSWERED"] > 0, (
        f"a fresh template's {alias!r} lens review counted {counts!r}, expected only unanswered questions"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A lens added by UpdateReviewTemplate has a readable lens review; once the update removes it,
    GetReviewTemplateLensReview for that lens is refused, and re-adding the lens restores the read.
    """
    wa = ctx.client("wellarchitected")
    arn = wa.create_review_template(
        TemplateName=ctx.unique_name("sim2real-tpl-lens-"),
        Description="template whose lens set changes",
        Lenses=[BASE],
        Tags={"sim2real": CHECK},
        ClientRequestToken=str(uuid.uuid4()),
    )["TemplateArn"]
    ctx.on_cleanup(_teardown(
        lambda a=arn: wa.delete_review_template(TemplateArn=a, ClientRequestToken=str(uuid.uuid4())),
        "ResourceNotFoundException",
    ))
    shape = (
        rf"^arn:aws[a-z-]*:wellarchitected:{re.escape(ctx.region)}:{ctx.account}"
        r":review-template/[a-f0-9]{32}$"
    )
    assert re.match(shape, arn), f"CreateReviewTemplate returned an ARN of the wrong shape: {arn!r}"
    _assert_lens_review(wa, arn, BASE)

    wa.update_review_template(TemplateArn=arn, LensesToAssociate=[EXTRA])
    _lenses_become(ctx, wa, arn, {BASE, EXTRA})
    _assert_lens_review(wa, arn, EXTRA)

    wa.update_review_template(TemplateArn=arn, LensesToDisassociate=[EXTRA])
    _lenses_become(ctx, wa, arn, {BASE})
    code, message = _refusal(lambda: wa.get_review_template_lens_review(TemplateArn=arn, LensAlias=EXTRA))
    got = (code, message.replace(arn, "<template-arn>"))
    expected = (
        "ValidationException",
        f"[Validation] No lens review for lens alias {EXTRA} was found in review template <template-arn>.",
    )
    assert got == expected, f"reading the removed lens's review gave {got!r}, expected {expected!r}"
    _assert_lens_review(wa, arn, BASE)

    wa.update_review_template(TemplateArn=arn, LensesToAssociate=[EXTRA])
    _lenses_become(ctx, wa, arn, {BASE, EXTRA})
    _assert_lens_review(wa, arn, EXTRA)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
