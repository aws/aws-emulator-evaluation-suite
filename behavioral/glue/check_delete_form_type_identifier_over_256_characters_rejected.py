"""delete-form-type-identifier-over-256-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-form-type-identifier-over-256-characters-rejected"
GROUP = "validation"
SERVICES = ["glue"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteFormType refuses a 257-character identifier and removes nothing; deleting the
    check's own form type by its id then succeeds, and GetFormType answers not-found for it.
    That legal-length delete is the refused request's accepted neighbour.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_DeleteFormType.html
    """
    glue = ctx.client("glue")
    name = "Dt" + "".join(ch for ch in ctx.unique_name("sim2real-delft-") if ch.isalnum())
    schema = f"structure {name} {{\n    steward: String\n}}"

    form_type_id = glue.put_form_type(Name=name, Schema=schema)["Id"]

    def drop_form_type(fid=form_type_id) -> None:
        try:
            glue.delete_form_type(Identifier=fid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise

    ctx.on_cleanup(drop_form_type)

    over_limit = name + "z" * (257 - len(name))
    got = _refusal(lambda: glue.delete_form_type(Identifier=over_limit))
    want = (
        "InvalidInputException",
        "1 validation error detected: Value at 'identifier' failed to satisfy constraint: "
        "Member must have length less than or equal to 256",
    )
    assert got == want, f"a 257-character identifier answered {got!r}, expected {want!r}"

    kept = glue.get_form_type(Identifier=form_type_id)
    assert (kept["Name"], kept["Schema"]) == (name, schema), (
        f"after the refused delete the form type reads {kept.get('Name')!r}, {kept.get('Schema')!r}"
    )

    glue.delete_form_type(Identifier=form_type_id)
    code, message = _refusal(lambda: glue.get_form_type(Identifier=form_type_id))
    assert code == "EntityNotFoundException", f"reading the deleted form type answered code {code!r}"
    assert message.startswith("Metadata form type ") and message.endswith(" not found."), (
        f"reading the deleted form type answered message {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
