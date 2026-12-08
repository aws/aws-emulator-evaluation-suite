"""review-template-upgrade-of-unattached-lens-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "review-template-upgrade-of-unattached-lens-rejected"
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


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _expect_masked(got, code, template, **ids):
    """Assert a refusal's code, and its message with each run-specific id shown as <name>."""
    got_code, got_message = got
    for name, value in ids.items():
        got_message = got_message.replace(value, f"<{name}>")
    assert (got_code, got_message) == (code, template), (
        f"expected {code} '{template}', got {got_code} '{got_message}'"
    )


def _settle(ctx, read, ok, what):
    """Read until ok(value) holds, inside the check's remaining time."""
    deadline = time.monotonic() + min(180.0, max(20.0, ctx.time_left() - 60.0))
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} before the poll deadline; last read {value!r}")
        time.sleep(1.5)


def _lens(name, qids):
    return json.dumps({
        "schemaVersion": "2021-11-01",
        "name": name,
        "description": "Lens published for a review template upgrade.",
        "pillars": [{
            "id": "attachpillar",
            "name": "Attachment Pillar",
            "questions": [{
                "id": q,
                "title": f"Does {q} hold?",
                "description": f"Asks whether {q} holds.",
                "choices": [{
                    "id": f"{q}_holds", "title": "It holds",
                    "helpfulResource": {"displayText": "What holding means."},
                    "improvementPlan": {"displayText": "Make it hold."},
                }],
                "riskRules": [
                    {"condition": f"{q}_holds", "risk": "NO_RISK"},
                    {"condition": "default", "risk": "HIGH_RISK"},
                ],
            } for q in qids],
        }],
    })


def _published_lens(ctx, wa, name, qids):
    """Import a custom lens, register its delete and publish 1.0; returns its ARN."""
    arn = wa.import_lens(
        JSONString=_lens(name, qids), ClientRequestToken=str(uuid.uuid4()),
        Tags={"sim2real": CHECK},
    )["LensArn"]
    ctx.on_cleanup(_teardown(
        lambda a=arn: wa.delete_lens(
            LensAlias=a, LensStatus="ALL", ClientRequestToken=str(uuid.uuid4())
        ),
        "ResourceNotFoundException",
    ))
    assert arn.startswith(f"arn:aws:wellarchitected:{ctx.region}:{ctx.account}:lens/"), (
        f"ImportLens returned an ARN of an unexpected shape: {arn!r}"
    )
    wa.create_lens_version(
        LensAlias=arn, LensVersion="1.0", IsMajorVersion=True,
        ClientRequestToken=str(uuid.uuid4()),
    )
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A review template refuses to upgrade a published lens it does not carry and leaves its lenses
    unchanged, while the identical upgrade of the lens it carries succeeds.
    """
    wa = ctx.client("wellarchitected")
    attached_name = ctx.unique_name("sim2real-behav-rtatt-")
    attached = _published_lens(ctx, wa, attached_name, ["qbase"])
    outside = _published_lens(ctx, wa, ctx.unique_name("sim2real-behav-rtout-"), ["qbase"])

    template_arn = wa.create_review_template(
        TemplateName=ctx.unique_name("sim2real-behav-rtatt-tpl-"),
        Description="Template carrying one of two custom lenses",
        Lenses=[attached],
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
    lenses_before = sorted(
        wa.get_review_template(TemplateArn=template_arn)["ReviewTemplate"]["Lenses"]
    )
    assert outside not in lenses_before, f"the template already carries {lenses_before!r}"

    wa.import_lens(
        LensAlias=attached, JSONString=_lens(attached_name, ["qbase", "qnext"]),
        ClientRequestToken=str(uuid.uuid4()),
    )
    wa.create_lens_version(
        LensAlias=attached, LensVersion="2.0", IsMajorVersion=True,
        ClientRequestToken=str(uuid.uuid4()),
    )
    _settle(
        ctx,
        lambda: wa.get_review_template(TemplateArn=template_arn)["ReviewTemplate"]["UpdateStatus"],
        lambda s: s == "LENS_NOT_CURRENT",
        "publishing major version 2.0 never marked the template LENS_NOT_CURRENT",
    )

    def upgrade(lens_alias):
        return wa.upgrade_review_template_lens_review(
            TemplateArn=template_arn, LensAlias=lens_alias, ClientRequestToken=str(uuid.uuid4()),
        )

    _expect_masked(
        _refusal(lambda: upgrade(outside)),
        "ResourceNotFoundException",
        "[ResourceNotFound] LENS with id <lens> not found. "
        "Lens <lens> is not associated with this review template",
        lens=outside,
    )
    lenses_after = sorted(
        wa.get_review_template(TemplateArn=template_arn)["ReviewTemplate"]["Lenses"]
    )
    assert lenses_after == lenses_before, (
        f"the refused upgrade changed the template's lenses from {lenses_before!r} to "
        f"{lenses_after!r}"
    )
    still = wa.get_review_template_lens_review(
        TemplateArn=template_arn, LensAlias=attached
    )["LensReview"]
    assert still["LensVersion"] == "1.0", (
        f"refusing the other lens moved the carried lens to {still['LensVersion']!r}"
    )

    upgrade(attached)
    moved = _settle(
        ctx,
        lambda: wa.get_review_template_lens_review(
            TemplateArn=template_arn, LensAlias=attached
        )["LensReview"],
        lambda r: r.get("LensVersion") == "2.0",
        "the upgrade of the carried lens never moved its review to 2.0",
    )
    assert moved["QuestionCounts"] == {"ANSWERED": 0, "UNANSWERED": 2}, (
        f"the upgraded review counts {moved['QuestionCounts']!r}; version 2.0 has two questions"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
