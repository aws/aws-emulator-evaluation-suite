"""create-glossary-over-limit-members-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-glossary-over-limit-members-rejected"
GROUP = "validation"
SERVICES = ["glue"]


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` draws; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the create was expected to be refused but returned {answer!r}")


def _drop_glossary(glue, glossary_id: str):
    def undo() -> None:
        try:
            glue.delete_glossary(Identifier=glossary_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise

    return undo


def _own_glossaries(glue, prefix: str) -> dict[str, str]:
    """Every listed glossary whose name starts with ``prefix``, name to id, over all pages."""
    found: dict[str, str] = {}
    token = None
    while True:
        page = glue.list_glossaries(**({"NextToken": token} if token else {}))
        for item in page.get("Items", []):
            if item["Name"].startswith(prefix):
                found[item["Name"]] = item["Id"]
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateGlossary accepts a 256-character name, a 2048-character description and a 255-character
    token, refuses each one character longer with InvalidInputException, and a refused create
    leaves no glossary behind, so its name stays free for a valid create.
    """
    glue = ctx.client("glue")
    stem = ctx.unique_name("sim2real-behav-glos-")

    longest = (stem + "-max-").ljust(256, "n")
    created = glue.create_glossary(Name=longest, Description="d" * 2048, ClientToken="t" * 255)
    ctx.on_cleanup(_drop_glossary(glue, created["Id"]))
    read = glue.get_glossary(Identifier=created["Id"])
    assert (len(read["Name"]), read["Name"] == longest) == (256, True), (
        f"the 256-character name read back as {len(read['Name'])} characters"
    )
    assert read.get("Description") == "d" * 2048, (
        f"the 2048-character description read back as {len(read.get('Description') or '')} characters"
    )

    too_long_name = (stem + "-over-").ljust(257, "n")
    got = _refusal(lambda: glue.create_glossary(Name=too_long_name))
    assert got == ("InvalidInputException", (
        "1 validation error detected: Value at 'name' failed to satisfy constraint: "
        "Member must have length less than or equal to 256")), (
        f"a 257-character name drew {got!r}"
    )

    reused = stem + "-reused"
    got = _refusal(lambda: glue.create_glossary(Name=reused, Description="d" * 2049))
    assert got == ("InvalidInputException", (
        "1 validation error detected: Value at 'description' failed to satisfy constraint: "
        "Member must have length less than or equal to 2048")), (
        f"a 2049-character description drew {got!r}"
    )
    got = _refusal(lambda: glue.create_glossary(Name=reused, ClientToken="t" * 256))
    assert got == ("InvalidInputException", (
        "1 validation error detected: Value at 'clientToken' failed to satisfy constraint: "
        "Member must have length less than or equal to 255")), (
        f"a 256-character client token drew {got!r}"
    )

    # the listing may trail the create; poll until the accepted glossary is listed
    deadline = time.monotonic() + 60
    while True:
        listed = _own_glossaries(glue, stem)
        if longest in listed or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert set(listed) == {longest}, (
        f"after three refused creates the glossaries under the run's prefix were "
        f"{sorted(len(n) for n in listed)} characters long, expected only the 256-character one"
    )

    accepted = glue.create_glossary(Name=reused, Description="the same name, now valid")
    ctx.on_cleanup(_drop_glossary(glue, accepted["Id"]))
    assert accepted["Name"] == reused, f"the valid create named its glossary {accepted['Name']!r}"
    again = glue.get_glossary(Identifier=accepted["Id"])
    assert (again["Name"], again.get("Description")) == (reused, "the same name, now valid"), (
        f"the glossary created after the refusals read back as {again['Name']!r}/{again.get('Description')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
