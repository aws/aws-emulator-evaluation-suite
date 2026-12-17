"""update-template-uncompilable-handlebars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-template-uncompilable-handlebars-rejected"
GROUP = "templates"
SERVICES = ["ses"]


def _refusal(call) -> tuple[str, str]:
    """(Code, Message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"UpdateTemplate was expected to be refused but answered {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateTemplate refuses a subject whose Handlebars block is never closed with InvalidTemplate
    and leaves the stored template as it was; the same block closed is accepted and stored.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_UpdateTemplate.html
    """
    ses = ctx.client("ses")
    name = ctx.unique_name("sim2real-tpl-hbs-")
    original = {
        "TemplateName": name,
        "SubjectPart": "Order {{order}}",
        "TextPart": "Order {{order}} is ready",
    }
    ses.create_template(Template=original)
    ctx.on_cleanup(lambda n=name: ses.delete_template(TemplateName=n))

    broken = dict(original, SubjectPart="Order {{#if order}}{{order}}")
    got = _refusal(lambda: ses.update_template(Template=broken))
    expected = ("InvalidTemplate", "Handlebars compilation failed for input Template Content")
    assert got == expected, f"an unclosed #if block: expected {expected!r}, got {got!r}"

    stored = ses.get_template(TemplateName=name)["Template"]
    assert stored == original, f"a refused update changed the stored template to {stored!r}"

    # Legal neighbour: the same block, closed, compiles and replaces the subject.
    closed = dict(original, SubjectPart="Order {{#if order}}{{order}}{{/if}}")
    ses.update_template(Template=closed)
    stored = ses.get_template(TemplateName=name)["Template"]
    assert stored == closed, f"the closed-block update stored {stored!r}, expected {closed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
