"""create-glossary-description-over-2048-characters-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-glossary-description-over-2048-characters-rejected"
GROUP = "validation"
SERVICES = ["glue"]

_LIMIT = 2048
_EXPECTED_MESSAGE = (
    "1 validation error detected: Value at 'description' failed to satisfy constraint: "
    f"Member must have length less than or equal to {_LIMIT}"
)


def _drop(undo):
    """A cleanup that treats only the glossary's own not-found code as already gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise

    return go


def _refused(fn) -> tuple[str, str, object]:
    """(code, message, None) for a refused call; a success is returned as its third element."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""), None
    return "", "", answer


def _names(glue) -> set[str]:
    seen: set[str] = set()
    token = None
    for _ in range(50):
        kwargs = {"MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        page = glue.list_glossaries(**kwargs)
        seen.update(g["Name"] for g in page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return seen
    raise AssertionError("ListGlossaries kept returning a NextToken after 50 pages")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A glossary Description of exactly 2048 characters is stored and read back whole, while one
    character more is refused with InvalidInputException and creates no glossary.
    """
    glue = ctx.client("glue")

    at_limit = ("d" * (_LIMIT - 1)) + "z"
    kept_name = ctx.unique_name("sim2real-gloss-desc-")
    made = glue.create_glossary(Name=kept_name, Description=at_limit)
    kept_id = made["Id"]
    assert re.fullmatch(r"[a-z0-9]{1,36}", kept_id), f"CreateGlossary returned Id {kept_id!r}"
    ctx.on_cleanup(_drop(lambda gid=kept_id: glue.delete_glossary(Identifier=gid)))

    read = glue.get_glossary(Identifier=kept_id)
    assert read["Name"] == kept_name, f"GetGlossary Name came back {read.get('Name')!r}"
    stored = read.get("Description", "")
    assert stored == at_limit, (
        f"a {_LIMIT}-character Description read back as {len(stored)} characters "
        f"ending {stored[-3:]!r}"
    )

    over_name = ctx.unique_name("sim2real-gloss-over-")
    code, message, accepted = _refused(
        lambda: glue.create_glossary(Name=over_name, Description=at_limit + "q")
    )
    if accepted is not None:
        ctx.on_cleanup(_drop(lambda gid=accepted["Id"]: glue.delete_glossary(Identifier=gid)))
    assert accepted is None, (
        f"a {_LIMIT + 1}-character Description was accepted as glossary {accepted!r}"
    )
    assert (code, message) == ("InvalidInputException", _EXPECTED_MESSAGE), (
        f"a {_LIMIT + 1}-character Description was refused with {(code, message)!r}"
    )

    # ListGlossaries may trail the create; read until the kept glossary shows, for up to 30 s.
    stop = time.monotonic() + 30
    listed = _names(glue)
    while kept_name not in listed and time.monotonic() < stop:
        time.sleep(2)
        listed = _names(glue)
    assert kept_name in listed, "the glossary created at the limit is missing from ListGlossaries"
    assert over_name not in listed, "the refused glossary name appears in ListGlossaries"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
