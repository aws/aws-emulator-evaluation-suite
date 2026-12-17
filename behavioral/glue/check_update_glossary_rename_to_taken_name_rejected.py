"""update-glossary-rename-to-taken-name-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-glossary-rename-to-taken-name-rejected"
GROUP = "naming"
SERVICES = ["glue"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_glossary(glue, glossary_id):
    """Cleanup that deletes one glossary; only its not-found answer means it is already gone."""

    def drop() -> None:
        try:
            glue.delete_glossary(Identifier=glossary_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise

    return drop


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Renaming a glossary to a name another glossary holds is refused and changes neither one,
    while a free name is accepted and the name it gave up becomes available to the other glossary.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_UpdateGlossary.html
    """
    glue = ctx.client("glue")
    first_name = ctx.unique_name("sim2real-gloss-first-")
    second_name = ctx.unique_name("sim2real-gloss-second-")
    free_name = ctx.unique_name("sim2real-gloss-free-")

    first_id = glue.create_glossary(Name=first_name, Description="first of two")["Id"]
    ctx.on_cleanup(_drop_glossary(glue, first_id))
    second_id = glue.create_glossary(Name=second_name, Description="second of two")["Id"]
    ctx.on_cleanup(_drop_glossary(glue, second_id))

    code, message = _refusal(lambda: glue.update_glossary(Identifier=first_id, Name=second_name))
    assert code == "AlreadyExistsException", f"renaming onto a taken name answered code {code!r}"
    assert message.startswith("A glossary with name '") and message.endswith("' already exists."), (
        f"renaming onto a taken name answered message {message!r}"
    )

    first = glue.get_glossary(Identifier=first_id)
    second = glue.get_glossary(Identifier=second_id)
    assert (first["Name"], first["Description"]) == (first_name, "first of two"), (
        f"the refused rename still changed the renamed glossary: {first['Name']!r}, "
        f"{first['Description']!r}"
    )
    assert (second["Name"], second["Description"]) == (second_name, "second of two"), (
        f"the refused rename changed the glossary holding the name: {second['Name']!r}, "
        f"{second['Description']!r}"
    )

    renamed = glue.update_glossary(Identifier=first_id, Name=free_name)
    assert renamed["Name"] == free_name, f"rename to a free name answered {renamed['Name']!r}"
    after = glue.get_glossary(Identifier=first_id)["Name"]
    assert after == free_name, f"after renaming to a free name GetGlossary shows {after!r}"

    # The name the first glossary gave up is free again: the second glossary may now take it.
    glue.update_glossary(Identifier=second_id, Name=first_name)
    taken = glue.get_glossary(Identifier=second_id)["Name"]
    assert taken == first_name, (
        f"the released name was not taken by the second glossary: GetGlossary shows {taken!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
