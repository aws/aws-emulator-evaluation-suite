"""review-template-tags-follow-tag-and-untag."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "review-template-tags-follow-tag-and-untag"
GROUP = "review-templates"
SERVICES = ["wellarchitected"]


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


def _tags_become(ctx, wa, arn, wanted):
    """Poll ListTagsForResource until it returns exactly ``wanted``; raise naming the last map."""
    deadline = time.monotonic() + max(20.0, min(90.0, ctx.time_left() - 30.0))
    while True:
        listed = wa.list_tags_for_resource(WorkloadArn=arn).get("Tags", {})
        if listed == wanted:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"ListTagsForResource returned {listed!r}, expected {wanted!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListTagsForResource on a review template returns the tags it was created with, then
    follows TagResource and UntagResource, agreeing with GetReviewTemplate's Tags; deleting the
    template makes it unreadable.
    """
    wa = ctx.client("wellarchitected")
    initial = {"sim2real": CHECK, "team": "alpha"}
    arn = wa.create_review_template(
        TemplateName=ctx.unique_name("sim2real-tpl-tags-"),
        Description="template whose tags change",
        Lenses=["wellarchitected"],
        Tags=initial,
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
    _tags_become(ctx, wa, arn, initial)

    wa.tag_resource(WorkloadArn=arn, Tags={"stage": "beta", "team": "bravo"})
    merged = {"sim2real": CHECK, "team": "bravo", "stage": "beta"}
    _tags_become(ctx, wa, arn, merged)

    wa.untag_resource(WorkloadArn=arn, TagKeys=["team"])
    remaining = {"sim2real": CHECK, "stage": "beta"}
    _tags_become(ctx, wa, arn, remaining)
    on_template = wa.get_review_template(TemplateArn=arn)["ReviewTemplate"].get("Tags")
    assert on_template == remaining, f"GetReviewTemplate Tags were {on_template!r}, expected {remaining!r}"

    wa.delete_review_template(TemplateArn=arn, ClientRequestToken=str(uuid.uuid4()))
    code, message = _refusal(lambda: wa.get_review_template(TemplateArn=arn))
    got = (code, message.replace(arn, "<template-arn>").replace(ctx.account, "<account>"))
    expected = (
        "ResourceNotFoundException",
        "[ResourceNotFound] No Review Template with ARN <template-arn> was found in account <account>.",
    )
    assert got == expected, f"reading the deleted template gave {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
