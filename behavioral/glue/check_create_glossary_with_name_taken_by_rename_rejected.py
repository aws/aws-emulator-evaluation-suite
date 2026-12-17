"""create-glossary-with-name-taken-by-rename-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-glossary-with-name-taken-by-rename-rejected"
GROUP = "name-uniqueness"
SERVICES = ["glue"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _ids_named(glue, name: str) -> list[str]:
    found: list[str] = []
    kwargs: dict = {}
    for _ in range(20):
        resp = glue.list_glossaries(**kwargs)
        found += [g["Id"] for g in resp.get("Items", []) if g.get("Name") == name]
        if not resp.get("NextToken"):
            return found
        kwargs["NextToken"] = resp["NextToken"]
    raise AssertionError("ListGlossaries still returned a NextToken after 20 pages")


def _poll_name(glue, glossary_id: str, name: str) -> dict:
    deadline = time.monotonic() + 60
    while True:
        got = glue.get_glossary(Identifier=glossary_id)
        if got["Name"] == name:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"GetGlossary still names {got['Name']!r} 60 s after the rename")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Renaming a glossary moves its name claim: CreateGlossary with the new name is refused with
    AlreadyExistsException, while the name it gave up can be created again at once.
    """
    glue = ctx.client("glue")
    old_name = ctx.unique_name("sim2real-glr-old-")
    new_name = ctx.unique_name("sim2real-glr-new-")

    first = glue.create_glossary(Name=old_name, Description="renamed glossary")
    first_id = first["Id"]
    assert re.fullmatch(r"[a-z0-9]{1,36}", first_id), f"CreateGlossary returned a malformed Id {first_id!r}"
    ctx.on_cleanup(_teardown(lambda: glue.delete_glossary(Identifier=first_id), "EntityNotFoundException"))

    glue.update_glossary(Identifier=first_id, Name=new_name)
    _poll_name(glue, first_id, new_name)

    code, message = _refusal(lambda: glue.create_glossary(Name=new_name, Description="second claim"))
    assert code == "AlreadyExistsException", (
        f"CreateGlossary on the renamed-to name answered {code!r}: {message!r}, expected AlreadyExistsException"
    )
    assert message.startswith("A glossary with name '") and message.endswith("' already exists."), (
        f"CreateGlossary on the renamed-to name answered the message {message!r}"
    )

    holders = _ids_named(glue, new_name)
    assert holders == [first_id], (
        f"{len(holders)} glossaries hold the renamed-to name, expected only the renamed one"
    )

    second = glue.create_glossary(Name=old_name, Description="reclaimed name")
    second_id = second["Id"]
    assert re.fullmatch(r"[a-z0-9]{1,36}", second_id), f"CreateGlossary returned a malformed Id {second_id!r}"
    ctx.on_cleanup(_teardown(lambda: glue.delete_glossary(Identifier=second_id), "EntityNotFoundException"))
    assert second_id != first_id, "the reclaimed name was handed the renamed glossary's id"
    reclaimed = glue.get_glossary(Identifier=second_id)
    assert (reclaimed["Name"], reclaimed["Description"]) == (old_name, "reclaimed name"), (
        f"the glossary created with the released name reads {reclaimed['Name']!r}/{reclaimed.get('Description')!r}"
    )
    kept = glue.get_glossary(Identifier=first_id)
    assert (kept["Name"], kept["Description"]) == (new_name, "renamed glossary"), (
        f"the renamed glossary reads {kept['Name']!r}/{kept.get('Description')!r} after the refused create"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
