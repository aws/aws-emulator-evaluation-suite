"""renamed-review-template-releases-its-old-name."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "renamed-review-template-releases-its-old-name"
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


def _new_template(ctx, wa, name, description):
    arn = wa.create_review_template(
        TemplateName=name,
        Description=description,
        Lenses=["wellarchitected"],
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
    return arn


def _names_by_arn(wa, arns):
    """Template names ListReviewTemplates reports for the given ARNs, across every page."""
    found, token = {}, None
    while True:
        kw = {"MaxResults": 50}
        if token:
            kw["NextToken"] = token
        page = wa.list_review_templates(**kw)
        for summary in page["ReviewTemplates"]:
            if summary["TemplateArn"] in arns:
                found[summary["TemplateArn"]] = summary["TemplateName"]
        token = page.get("NextToken")
        if not token:
            return found


def _listed_as(ctx, wa, wanted):
    """Poll ListReviewTemplates until it names each ARN in ``wanted`` as mapped; raise naming the last."""
    deadline = time.monotonic() + max(20.0, min(90.0, ctx.time_left() - 30.0))
    while True:
        found = _names_by_arn(wa, set(wanted))
        if found == wanted:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"ListReviewTemplates named {found!r}, expected {wanted!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateReviewTemplate renames a template and replaces its description and notes; reads and
    the listing follow the new name, the old name is free for a new template, and the new one is held.
    """
    wa = ctx.client("wellarchitected")
    old_name = ctx.unique_name("sim2real-tpl-old-")
    new_name = ctx.unique_name("sim2real-tpl-new-")

    arn = _new_template(ctx, wa, old_name, "template before its rename")
    _listed_as(ctx, wa, {arn: old_name})

    updated = wa.update_review_template(
        TemplateArn=arn,
        TemplateName=new_name,
        Description="template after its rename",
        Notes="notes written by the update",
    )["ReviewTemplate"]
    echoed = (updated.get("TemplateArn") == arn, updated.get("TemplateName"),
              updated.get("Description"), updated.get("Notes"), updated.get("Lenses"))
    want = (True, new_name, "template after its rename", "notes written by the update", ["wellarchitected"])
    assert echoed == want, f"UpdateReviewTemplate returned (same ARN, name, description, notes, lenses) {echoed!r}, expected {want!r}"

    read = wa.get_review_template(TemplateArn=arn)["ReviewTemplate"]
    seen = (read.get("TemplateName"), read.get("Description"), read.get("Notes"))
    assert seen == want[1:4], f"GetReviewTemplate read (name, description, notes) {seen!r}, expected {want[1:4]!r}"
    _listed_as(ctx, wa, {arn: new_name})

    reused = _new_template(ctx, wa, old_name, "template reusing a released name")
    assert reused != arn, "a template created under the released name returned the renamed template's ARN"
    _listed_as(ctx, wa, {arn: new_name, reused: old_name})

    def _create_on_held_name():
        out = wa.create_review_template(
            TemplateName=new_name,
            Description="template on a name already held",
            Lenses=["wellarchitected"],
            Tags={"sim2real": CHECK},
            ClientRequestToken=str(uuid.uuid4()),
        )
        ctx.on_cleanup(_teardown(
            lambda a=out["TemplateArn"]: wa.delete_review_template(
                TemplateArn=a, ClientRequestToken=str(uuid.uuid4())),
            "ResourceNotFoundException",
        ))
        return out

    code, message = _refusal(_create_on_held_name)
    got = (code, message.replace(new_name, "<name>"))
    expected = ("ConflictException", "[Conflict] A review template with name <name> already exists.")
    assert got == expected, f"creating a template on the renamed template's name gave {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
