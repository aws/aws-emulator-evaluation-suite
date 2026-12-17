"""update-glossary-description-over-2048-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-glossary-description-over-2048-characters-rejected"
GROUP = "validation"
SERVICES = ["glue"]

_LIMIT = 2048
_TOO_LONG = (
    "InvalidInputException",
    "1 validation error detected: Value at 'description' failed to satisfy constraint: "
    f"Member must have length less than or equal to {_LIMIT}",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the update to be refused, but it returned {result!r}")


def _stored_description(glue, glossary_id: str) -> str:
    return glue.get_glossary(Identifier=glossary_id).get("Description", "")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateGlossary stores a 2048-character description and refuses 2049, leaving the stored one.

    The bound counts characters: 1100 two-byte characters (2200 UTF-8 bytes) are stored intact.
    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_UpdateGlossary.html
    """
    glue = ctx.client("glue")
    name = ctx.unique_name("sim2real-glossary-desc-")
    created = glue.create_glossary(Name=name, Description="Reporting vocabulary")
    glossary_id = created["Id"]
    ctx.on_cleanup(
        _teardown(lambda: glue.delete_glossary(Identifier=glossary_id), "EntityNotFoundException")
    )

    at_limit = "q" * _LIMIT
    updated = glue.update_glossary(Identifier=glossary_id, Description=at_limit)
    assert updated.get("Description") == at_limit, (
        f"UpdateGlossary echoed a description of length {len(updated.get('Description', ''))}, "
        f"expected the {_LIMIT}-character one it was sent"
    )
    stored = _stored_description(glue, glossary_id)
    assert stored == at_limit, (
        f"GetGlossary holds a description of length {len(stored)}, expected {_LIMIT} characters"
    )

    got = _refusal(lambda: glue.update_glossary(Identifier=glossary_id, Description="q" * (_LIMIT + 1)))
    assert got == _TOO_LONG, f"a {_LIMIT + 1}-character description gave {got!r}, expected {_TOO_LONG!r}"
    stored = _stored_description(glue, glossary_id)
    assert stored == at_limit, (
        f"after the refused update GetGlossary holds a description of length {len(stored)}, "
        f"expected the earlier {_LIMIT}-character one"
    )

    multibyte = "é" * 1100
    assert len(multibyte.encode("utf-8")) > _LIMIT, "the multibyte description must exceed 2048 bytes"
    updated = glue.update_glossary(Identifier=glossary_id, Description=multibyte)
    assert updated.get("Description") == multibyte, (
        f"UpdateGlossary echoed {len(updated.get('Description', ''))} characters for a 1100-character "
        "description of two-byte characters"
    )
    stored = _stored_description(glue, glossary_id)
    assert stored == multibyte, (
        f"GetGlossary holds {len(stored)} characters ({stored[:8]!r}...), expected the 1100 "
        "two-byte characters sent"
    )

    got = _refusal(lambda: glue.update_glossary(Identifier=glossary_id, Description="é" * (_LIMIT + 1)))
    assert got == _TOO_LONG, (
        f"a {_LIMIT + 1}-character multibyte description gave {got!r}, expected {_TOO_LONG!r}"
    )
    stored = _stored_description(glue, glossary_id)
    assert stored == multibyte, (
        f"after the refused multibyte update GetGlossary holds {len(stored)} characters, "
        "expected the 1100 stored before it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
