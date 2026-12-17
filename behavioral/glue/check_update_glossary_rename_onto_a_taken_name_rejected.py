"""update-glossary-rename-onto-a-taken-name-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-glossary-rename-onto-a-taken-name-rejected"
GROUP = "uniqueness"
SERVICES = ["glue"]

GLOSSARY_ID = re.compile(r"[a-z0-9]{1,36}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _glossary_id(made: dict) -> str:
    """The Id CreateGlossary returned, held to the model's GlossaryId shape."""
    gid = made["Id"]
    assert GLOSSARY_ID.fullmatch(gid), f"CreateGlossary returned an Id outside [a-z0-9]{{1,36}} ({len(gid)} chars)"
    return gid


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the rename succeeded: {result!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateGlossary refuses to rename a glossary onto a name another glossary holds and leaves
    both as they were, while renaming it to a free name succeeds and frees its old name.
    """
    glue = ctx.client("glue")
    held = ctx.unique_name("sim2real-gloss-held-")
    mover = ctx.unique_name("sim2real-gloss-mover-")
    held_id = _glossary_id(glue.create_glossary(Name=held, Description="keeps its name"))
    ctx.on_cleanup(_teardown(lambda: glue.delete_glossary(Identifier=held_id),
                             "EntityNotFoundException"))
    mover_id = _glossary_id(glue.create_glossary(Name=mover, Description="tries to take a name"))
    ctx.on_cleanup(_teardown(lambda: glue.delete_glossary(Identifier=mover_id),
                             "EntityNotFoundException"))

    code, message = _refusal(lambda: glue.update_glossary(Identifier=mover_id, Name=held))
    assert code == "AlreadyExistsException", f"renaming onto a taken name was answered {code!r}"
    assert message.startswith("A glossary with name '") and message.endswith("' already exists."), (
        f"renaming onto a taken name was refused with the message {message!r}"
    )

    mover_now = glue.get_glossary(Identifier=mover_id)
    held_now = glue.get_glossary(Identifier=held_id)
    assert mover_now["Name"] == mover, f"the refused rename still renamed it to {mover_now['Name']!r}"
    assert mover_now["Description"] == "tries to take a name", (
        f"the refused rename changed the description to {mover_now['Description']!r}"
    )
    assert held_now["Name"] == held, f"the name holder was renamed to {held_now['Name']!r}"

    free = ctx.unique_name("sim2real-gloss-free-")
    glue.update_glossary(Identifier=mover_id, Name=free)
    assert glue.get_glossary(Identifier=mover_id)["Name"] == free, (
        "renaming to a free name did not take effect"
    )

    reuse_id = _glossary_id(glue.create_glossary(Name=mover, Description="takes the freed name"))
    ctx.on_cleanup(_teardown(lambda: glue.delete_glossary(Identifier=reuse_id),
                             "EntityNotFoundException"))
    assert reuse_id not in (mover_id, held_id), "the freed name resolved to an existing glossary"
    assert glue.get_glossary(Identifier=reuse_id)["Name"] == mover, (
        "the glossary created under the freed name does not carry it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
