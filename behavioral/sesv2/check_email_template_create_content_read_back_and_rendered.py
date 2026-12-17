"""email-template-create-content-read-back-and-rendered."""
from __future__ import annotations

import email
import email.policy
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "email-template-create-content-read-back-and-rendered"
GROUP = "templates"
SERVICES = ["sesv2"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _decoded_bodies(raw: str) -> dict[str, str]:
    """Each text part of a rendered MIME message by content type, transfer-decoded and stripped."""
    msg = email.message_from_string(raw, policy=email.policy.default)
    return {
        part.get_content_type(): part.get_content().strip()
        for part in msg.walk()
        if part.get_content_maintype() == "text"
    }


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """GetEmailTemplate returns the subject, text, HTML and tags CreateEmailTemplate stored,
    the stored template renders with substituted values, and a deleted one reads NotFound.
    """
    ses = ctx.client("sesv2")
    name = ctx.unique_name("sim2real-tpl-echo-")
    content = {
        "Subject": "Invoice {{invoice}} for {{who}}",
        "Text": "Hello {{who}}, invoice {{invoice}} is ready.",
        "Html": "<p>Hello <b>{{who}}</b>, invoice {{invoice}} is ready.</p>",
    }
    sent_tags = [{"Key": "sim2real", "Value": CHECK}, {"Key": "tier", "Value": "gold"}]

    ses.create_email_template(TemplateName=name, TemplateContent=content, Tags=sent_tags)
    ctx.on_cleanup(_teardown(
        lambda n=name: ses.delete_email_template(TemplateName=n), "NotFoundException"
    ))

    got = ses.get_email_template(TemplateName=name)
    assert got["TemplateName"] == name, f"TemplateName read back as {got['TemplateName']!r}"
    assert got["TemplateContent"] == content, (
        f"TemplateContent read back as {got['TemplateContent']!r}, sent {content!r}"
    )
    read_tags = sorted(got.get("Tags", []), key=lambda t: t["Key"])
    assert read_tags == sorted(sent_tags, key=lambda t: t["Key"]), (
        f"Tags read back as {read_tags!r}, sent {sent_tags!r}"
    )

    data = {"who": "Jane Doe", "invoice": "A-17"}
    rendered = ses.test_render_email_template(
        TemplateName=name, TemplateData=json.dumps(data)
    )["RenderedTemplate"]
    subject = f"Invoice {data['invoice']} for {data['who']}"
    assert f"Subject: {subject}" in rendered, (
        f"the rendered message carries no subject {subject!r}: {rendered[:300]!r}"
    )
    assert "{{" not in rendered, f"the rendered message kept a placeholder: {rendered[:300]!r}"
    bodies = _decoded_bodies(rendered)
    want = {
        "text/plain": f"Hello {data['who']}, invoice {data['invoice']} is ready.",
        "text/html": f"<p>Hello <b>{data['who']}</b>, invoice {data['invoice']} is ready.</p>",
    }
    assert bodies == want, f"the rendered body parts decoded to {bodies!r}, expected {want!r}"

    ses.delete_email_template(TemplateName=name)
    gone = _refusal(lambda: ses.get_email_template(TemplateName=name))
    assert gone == ("NotFoundException", f"Template {name} does not exist."), (
        f"GetEmailTemplate after the delete answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
