"""update-glossary-description-over-2048-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-glossary-description-over-2048-rejected"
GROUP = "business-glossary"
SERVICES = ["glue"]

_MAX_DESCRIPTION = 2048


def _teardown(undo, *gone_codes: str):
    """Run ``undo()``; only the codes that mean the resource is already gone are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` meets; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateGlossary with a 2049-character Description is refused and leaves the glossary's name and
    description as they were; a 2048-character Description is accepted and read back whole.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/catalog-business-glossaries.html
    """
    glue = ctx.client("glue")
    name = ctx.unique_name("sim2real-gloss-desc-")

    made = glue.create_glossary(Name=name, Description="original description")
    glossary_id = made["Id"]
    assert isinstance(glossary_id, str) and re.fullmatch(r"[a-z0-9]{1,36}", glossary_id), (
        f"CreateGlossary returned an Id of {len(str(glossary_id))} characters outside [a-z0-9]{{1,36}}"
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_glossary(Identifier=glossary_id), "EntityNotFoundException"))

    too_long = "d" * (_MAX_DESCRIPTION + 1)
    code, message = _refused(lambda: glue.update_glossary(
        Identifier=glossary_id, Name=name + "-renamed", Description=too_long,
    ))
    assert (code, message) == (
        "InvalidInputException",
        "1 validation error detected: Value at 'description' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_MAX_DESCRIPTION}",
    ), (
        f"UpdateGlossary with a {len(too_long)}-character Description answered {(code, message)!r}"
    )

    after_refusal = glue.get_glossary(Identifier=glossary_id)
    assert after_refusal["Name"] == name, f"the refused update renamed the glossary to {after_refusal['Name']!r}"
    assert after_refusal["Description"] == "original description", (
        f"the refused update left a Description of {len(after_refusal.get('Description', ''))} characters"
    )

    longest = "d" * _MAX_DESCRIPTION
    updated = glue.update_glossary(Identifier=glossary_id, Name=name + "-renamed", Description=longest)
    assert updated["Id"] == glossary_id, "UpdateGlossary answered for another glossary id"

    got = glue.get_glossary(Identifier=glossary_id)
    assert got["Name"] == name + "-renamed", f"GetGlossary Name was {got['Name']!r}"
    assert got["Description"] == longest, (
        f"GetGlossary Description had {len(got.get('Description', ''))} characters, expected {_MAX_DESCRIPTION}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
