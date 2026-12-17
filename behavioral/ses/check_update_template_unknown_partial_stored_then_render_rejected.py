"""update-template-unknown-partial-stored-then-render-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-template-unknown-partial-stored-then-render-rejected"
GROUP = "templates"
SERVICES = ["ses"]


def _refusal(call) -> tuple[str, str]:
    """(Code, Message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"TestRenderTemplate was expected to be refused but answered {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateTemplate stores a text part that names a partial no template defines, and rendering it
    is then refused with InvalidTemplate naming the partial; an update without it renders again.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_UpdateTemplate.html
    """
    ses = ctx.client("ses")
    name = ctx.unique_name("sim2real-tpl-part-")
    partial = ctx.unique_name("nopart")
    data = json.dumps({"guest": "Lin"})
    plain = {"TemplateName": name, "SubjectPart": "Welcome {{guest}}", "TextPart": "Hi {{guest}}"}
    ses.create_template(Template=plain)
    ctx.on_cleanup(lambda n=name: ses.delete_template(TemplateName=n))

    rendered = ses.test_render_template(TemplateName=name, TemplateData=data)["RenderedTemplate"]
    assert "Subject: Welcome Lin" in rendered, f"the plain template rendered {rendered[:300]!r}"

    with_partial = dict(plain, TextPart="Hi {{guest}} {{> " + partial + "}}")
    ses.update_template(Template=with_partial)
    stored = ses.get_template(TemplateName=name)["Template"]
    assert stored == with_partial, f"the update naming a partial stored {stored!r}"

    got = _refusal(lambda: ses.test_render_template(TemplateName=name, TemplateData=data))
    expected = ("InvalidTemplate", f"Invalid template: Unknown partial <{partial}>")
    assert got == expected, f"rendering an unknown partial: expected {expected!r}, got {got!r}"

    ses.update_template(Template=plain)
    again = ses.test_render_template(TemplateName=name, TemplateData=data)["RenderedTemplate"]
    assert "Subject: Welcome Lin" in again, f"after removing the partial the render gave {again[:300]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
