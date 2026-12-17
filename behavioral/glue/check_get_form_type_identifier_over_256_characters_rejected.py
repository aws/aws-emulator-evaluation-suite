"""get-form-type-identifier-over-256-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-form-type-identifier-over-256-characters-rejected"
GROUP = "validation"
SERVICES = ["glue"]

_TOO_LONG = (
    "1 validation error detected: Value at 'identifier' failed to satisfy constraint: "
    "Member must have length less than or equal to 256"
)


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _form_type_name(ctx) -> str:
    """A unique form type name: a capital letter, then word characters only."""
    return "Ft" + "".join(ch for ch in ctx.unique_name("sim2real-getft-") if ch.isalnum())


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetFormType refuses a 257-character identifier as invalid input, while a 256-character
    one passes validation and answers not-found, and the check's own form type still reads back.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_GetFormType.html
    """
    glue = ctx.client("glue")
    name = _form_type_name(ctx)
    schema = f"structure {name} {{\n    owner: String\n}}"

    form_type_id = glue.put_form_type(Name=name, Schema=schema)["Id"]

    def drop_form_type(fid=form_type_id) -> None:
        try:
            glue.delete_form_type(Identifier=fid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise

    ctx.on_cleanup(drop_form_type)

    own = glue.get_form_type(Identifier=form_type_id)
    assert (own["Name"], own["Schema"]) == (name, schema), (
        f"the form type read back as {own.get('Name')!r} with schema {own.get('Schema')!r}"
    )

    # A form type name is at most 128 characters, so no form type answers to this bare 256-character id.
    at_limit = "Q" + "x" * 255
    code, message = _refusal(lambda: glue.get_form_type(Identifier=at_limit))
    assert code == "EntityNotFoundException", f"a 256-character identifier answered code {code!r}"
    assert message.startswith("Metadata form type ") and message.endswith(" not found."), (
        f"a 256-character identifier answered message {message!r}"
    )

    over_limit = at_limit + "x"
    got = _refusal(lambda: glue.get_form_type(Identifier=over_limit))
    want = ("InvalidInputException", _TOO_LONG)
    assert got == want, f"a 257-character identifier answered {got!r}, expected {want!r}"

    again = glue.get_form_type(Identifier=form_type_id)
    assert again["Schema"] == schema, (
        f"after the refused reads the form type's schema is {again.get('Schema')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
