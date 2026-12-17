"""get-template-omits-parts-the-template-does-not-set."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-template-omits-parts-the-template-does-not-set"
GROUP = "template"
SERVICES = ["ses"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetTemplate returns exactly the parts the template holds: a text-only template has no
    HtmlPart, and an update that swaps the text body for an HTML body leaves no TextPart behind.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_GetTemplate.html
    """
    ses = ctx.client("ses")
    name = ctx.unique_name("sim2real-gtp-")
    subject = "Order {{order}} is ready"
    text_body = "Hello {{who}},\r\nyour order {{order}} ships today."
    html_body = "<h1>Hi {{who}}</h1><p>Order <b>{{order}}</b> ships today.</p>"

    ses.create_template(Template={"TemplateName": name, "SubjectPart": subject, "TextPart": text_body})
    ctx.on_cleanup(_teardown(lambda n=name: ses.delete_template(TemplateName=n), "TemplateDoesNotExist"))

    first = ses.get_template(TemplateName=name)["Template"]
    assert first == {"TemplateName": name, "SubjectPart": subject, "TextPart": text_body}, (
        f"a subject+text template must read back with exactly those parts, got {first!r}"
    )

    ses.update_template(Template={"TemplateName": name, "SubjectPart": subject, "HtmlPart": html_body})
    second = ses.get_template(TemplateName=name)["Template"]
    assert second == {"TemplateName": name, "SubjectPart": subject, "HtmlPart": html_body}, (
        f"UpdateTemplate replaces the whole template, so only subject+html may remain, got {second!r}"
    )

    rendered = ses.test_render_template(
        TemplateName=name, TemplateData='{"who": "Ana", "order": "A-17"}'
    )["RenderedTemplate"]
    assert "<b>A-17</b>" in rendered and "Hi Ana" in rendered, (
        f"the rendered message should carry the substituted HTML body, got {rendered!r}"
    )
    assert "ships today." in rendered and "your order" not in rendered, (
        f"the replaced text body must not render any more, got {rendered!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
