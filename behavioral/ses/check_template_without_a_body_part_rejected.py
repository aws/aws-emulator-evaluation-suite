"""template-without-a-body-part-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "template-without-a-body-part-rejected"
GROUP = "templates"
SERVICES = ["ses"]


def _undo(ses, name: str):
    """Teardown deleting one template; only TemplateDoesNotExist counts as already gone."""

    def drop() -> None:
        try:
            ses.delete_template(TemplateName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TemplateDoesNotExist":
                raise

    return drop


def _code_and_message(fn) -> tuple[str, str]:
    """The (Error.Code, Error.Message) ``fn`` raises; returning normally is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _read_back(ses, name: str, budget_s: float = 30.0) -> dict:
    """GetTemplate for a template just created, retrying only TemplateDoesNotExist until it reads."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return ses.get_template(TemplateName=name)["Template"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TemplateDoesNotExist" or time.monotonic() > deadline:
                raise
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A template needs an HTML or a text body beside its subject: a subject with an HTML part
    is stored, a subject alone is refused and stores nothing until a text part is added.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_Template.html
    """
    ses = ctx.client("ses")
    html_name = ctx.unique_name("sim2real-tplhtml")
    bare_name = ctx.unique_name("sim2real-tplbare")

    ses.create_template(
        Template={"TemplateName": html_name, "SubjectPart": "Hello {{who}}", "HtmlPart": "<b>{{who}}</b>"}
    )
    ctx.on_cleanup(_undo(ses, html_name))
    stored = _read_back(ses, html_name)
    assert stored == {
        "TemplateName": html_name, "SubjectPart": "Hello {{who}}", "HtmlPart": "<b>{{who}}</b>"
    }, f"the subject-and-HTML template read back as {stored!r}"

    ctx.on_cleanup(_undo(ses, bare_name))
    got = _code_and_message(
        lambda: ses.create_template(Template={"TemplateName": bare_name, "SubjectPart": "Hello"})
    )
    expected = ("InvalidParameterValue", "Template must specify at least one of the parts.")
    assert got == expected, f"a subject-only template: expected {expected!r}, got {got!r}"

    missing = _code_and_message(lambda: ses.get_template(TemplateName=bare_name))
    assert missing == ("TemplateDoesNotExist", f"Template {bare_name} does not exist."), (
        f"reading the refused template gave {missing!r}"
    )

    ses.create_template(
        Template={"TemplateName": bare_name, "SubjectPart": "Hello", "TextPart": "plain body"}
    )
    fixed = _read_back(ses, bare_name)
    assert fixed == {"TemplateName": bare_name, "SubjectPart": "Hello", "TextPart": "plain body"}, (
        f"the template with a text part read back as {fixed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
