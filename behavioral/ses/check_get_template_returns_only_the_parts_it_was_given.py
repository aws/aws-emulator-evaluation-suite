"""get-template-returns-only-the-parts-it-was-given."""
from __future__ import annotations

import email
import json
import time
from email import policy

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-template-returns-only-the-parts-it-was-given"
GROUP = "templates"
SERVICES = ["ses"]


def _delete_later(ses, name: str):
    """Teardown for one template; TemplateDoesNotExist alone means it is already gone."""

    def drop() -> None:
        try:
            ses.delete_template(TemplateName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TemplateDoesNotExist":
                raise

    return drop


def _fetch(ses, name: str, budget_s: float = 30.0) -> dict:
    """GetTemplate's Template, retrying only TemplateDoesNotExist while a new template appears."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return ses.get_template(TemplateName=name)["Template"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TemplateDoesNotExist" or time.monotonic() > deadline:
                raise
        time.sleep(1.0)


def _bodies(rendered: str) -> tuple[str, dict, str]:
    """(top content type, {text/* type: decoded body}, Subject) of a rendered MIME message."""
    msg = email.message_from_string(rendered, policy=policy.default)
    bodies = {
        part.get_content_type(): part.get_content().strip()
        for part in msg.walk()
        if part.get_content_maintype() == "text"
    }
    return msg.get_content_type(), bodies, str(msg["Subject"])


_CASES = (
    ("text", {"SubjectPart": "Note for {{who}}", "TextPart": "Plain words for {{who}}"},
     "text/plain", {"text/plain": "Plain words for Jane Doe"}, "Note for Jane Doe"),
    ("html", {"SubjectPart": "Card for {{who}}", "HtmlPart": "<p>Markup for {{who}}</p>"},
     "text/html", {"text/html": "<p>Markup for Jane Doe</p>"}, "Card for Jane Doe"),
    ("both", {"SubjectPart": "All for {{who}}", "TextPart": "T {{who}}", "HtmlPart": "<i>H {{who}}</i>"},
     "multipart/alternative", {"text/plain": "T Jane Doe", "text/html": "<i>H Jane Doe</i>"},
     "All for Jane Doe"),
)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetTemplate returns exactly the parts a template was created with and omits the others,
    and a render carries only those bodies: text alone, HTML alone, or both as alternatives.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_GetTemplate.html
    """
    ses = ctx.client("ses")
    for label, parts, top_type, bodies, subject in _CASES:
        name = ctx.unique_name(f"sim2real-tplparts-{label}")
        ses.create_template(Template={"TemplateName": name, **parts})
        ctx.on_cleanup(_delete_later(ses, name))

        stored = _fetch(ses, name)
        assert stored == {"TemplateName": name, **parts}, (
            f"{label}: GetTemplate returned {stored!r}, expected exactly the parts sent {parts!r}"
        )

        rendered = ses.test_render_template(
            TemplateName=name, TemplateData=json.dumps({"who": "Jane Doe"})
        )["RenderedTemplate"]
        got = _bodies(rendered)
        assert got == (top_type, bodies, subject), (
            f"{label}: rendered as {got!r}, expected {(top_type, bodies, subject)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
