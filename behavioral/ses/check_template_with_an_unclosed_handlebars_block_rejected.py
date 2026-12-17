"""template-with-an-unclosed-handlebars-block-rejected."""
from __future__ import annotations

import email
import json
import time
from email import policy

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "template-with-an-unclosed-handlebars-block-rejected"
GROUP = "templates"
SERVICES = ["ses"]


def _cleanup_for(ses, name: str):
    """Delete one template at teardown; anything but TemplateDoesNotExist raises."""

    def drop() -> None:
        try:
            ses.delete_template(TemplateName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TemplateDoesNotExist":
                raise

    return drop


def _refusal_of(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a normal return fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got a normal answer {out!r}")


def _render(ses, name: str, data: dict, budget_s: float = 30.0) -> str:
    """The rendered text body, retrying only TemplateDoesNotExist while a new template appears."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            raw = ses.test_render_template(TemplateName=name, TemplateData=json.dumps(data))[
                "RenderedTemplate"
            ]
            return email.message_from_string(raw, policy=policy.default).get_content().strip()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TemplateDoesNotExist" or time.monotonic() > deadline:
                raise
        time.sleep(1.0)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTemplate compiles the Handlebars body: an {{#if}} block left open is refused with
    InvalidTemplate and stores nothing, while the same block closed is stored and renders.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_CreateTemplate.html
    """
    ses = ctx.client("ses")
    good = ctx.unique_name("sim2real-tplif-ok")
    broken = ctx.unique_name("sim2real-tplif-open")

    ses.create_template(
        Template={"TemplateName": good, "SubjectPart": "Status", "TextPart": "{{#if vip}}gold{{/if}} member"}
    )
    ctx.on_cleanup(_cleanup_for(ses, good))
    rendered = _render(ses, good, {"vip": True})
    assert rendered == "gold member", f"the closed block rendered its true branch as {rendered!r}"

    ctx.on_cleanup(_cleanup_for(ses, broken))
    got = _refusal_of(
        lambda: ses.create_template(
            Template={"TemplateName": broken, "SubjectPart": "Status", "TextPart": "{{#if vip}}gold member"}
        )
    )
    expected = ("InvalidTemplate", "Handlebars compilation failed for input Template Content")
    assert got == expected, f"an unclosed block: expected {expected!r}, got {got!r}"

    absent = _refusal_of(lambda: ses.get_template(TemplateName=broken))
    assert absent == ("TemplateDoesNotExist", f"Template {broken} does not exist."), (
        f"reading the refused template gave {absent!r}"
    )

    ses.create_template(
        Template={"TemplateName": broken, "SubjectPart": "Status", "TextPart": "{{#if vip}}gold{{/if}} member"}
    )
    plain = _render(ses, broken, {"vip": False})
    assert plain == "member", (
        f"the repaired template rendered its false branch as {plain!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
