"""update-template-omitted-part-is-dropped-not-kept."""
from __future__ import annotations

import email
import json

from behavioral_harness import tags

CHECK = "update-template-omitted-part-is-dropped-not-kept"
GROUP = "templates"
SERVICES = ["ses"]


def _body_types(rendered: str) -> set[str]:
    """The leaf MIME content types of a rendered message."""
    msg = email.message_from_string(rendered)
    return {p.get_content_type() for p in msg.walk() if not p.is_multipart()}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateTemplate replaces the whole template: a part the update omits (HtmlPart) is gone from
    GetTemplate and from the rendered message, while the supplied subject and text render with data.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_UpdateTemplate.html
    Reference: https://docs.aws.amazon.com/ses/latest/dg/send-personalized-email-api.html
    """
    ses = ctx.client("ses")
    name = ctx.unique_name("sim2real-tpl-repl-")
    reader = ctx.unique_name("reader-")
    data = json.dumps({"reader": reader})

    ses.create_template(Template={
        "TemplateName": name,
        "SubjectPart": "Draft for {{reader}}",
        "TextPart": "Plain draft for {{reader}}",
        "HtmlPart": "<p>Rich draft for {{reader}}</p>",
    })
    ctx.on_cleanup(lambda n=name: ses.delete_template(TemplateName=n))

    before = ses.test_render_template(TemplateName=name, TemplateData=data)["RenderedTemplate"]
    types_before = _body_types(before)
    assert types_before == {"text/plain", "text/html"}, (
        f"the three-part template rendered parts {sorted(types_before)!r}, expected text and html"
    )

    ses.update_template(Template={
        "TemplateName": name,
        "SubjectPart": "Final for {{reader}}",
        "TextPart": "Plain final for {{reader}}",
    })

    stored = ses.get_template(TemplateName=name)["Template"]
    assert stored == {
        "TemplateName": name,
        "SubjectPart": "Final for {{reader}}",
        "TextPart": "Plain final for {{reader}}",
    }, f"after an update without HtmlPart GetTemplate returned {stored!r}"

    after = ses.test_render_template(TemplateName=name, TemplateData=data)["RenderedTemplate"]
    msg = email.message_from_string(after)
    assert msg["Subject"] == f"Final for {reader}", f"rendered Subject was {msg['Subject']!r}"
    types_after = _body_types(after)
    assert types_after == {"text/plain"}, (
        f"after the html part was omitted the render held parts {sorted(types_after)!r}"
    )
    text = next(p for p in msg.walk() if p.get_content_type() == "text/plain")
    body = text.get_payload(decode=True).decode(text.get_content_charset() or "utf-8")
    assert body.strip() == f"Plain final for {reader}", f"rendered text body was {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
