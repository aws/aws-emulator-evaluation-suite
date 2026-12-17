"""create-glossary-client-token-over-255-rejected."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-glossary-client-token-over-255-rejected"
GROUP = "business-context"
SERVICES = ["glue"]

_GLOSSARY_ID = re.compile(r"^[a-z0-9]{1,36}$")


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
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _glossary_ids(glue, name: str) -> list[str]:
    ids: list[str] = []
    kwargs: dict = {}
    for _ in range(50):
        page = glue.list_glossaries(**kwargs)
        ids.extend(g["Id"] for g in page.get("Items", []) if g.get("Name") == name)
        if not page.get("NextToken"):
            return ids
        kwargs["NextToken"] = page["NextToken"]
    raise AssertionError("ListGlossaries kept paging past 50 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateGlossary with a 256-character ClientToken is refused and creates nothing, while the
    same request with a 255-character token creates the one glossary that then lists.
    """
    glue = ctx.client("glue")
    raw = ctx.client("glue", config=Config(parameter_validation=False))

    name = ctx.unique_name("sim2real-tokenlen-")
    token = (name + "-" + "t" * 255)[:255]

    got = _refusal(lambda: raw.create_glossary(Name=name, ClientToken=token + "x"))
    expected = (
        "InvalidInputException",
        "1 validation error detected: Value at 'clientToken' failed to satisfy constraint: "
        "Member must have length less than or equal to 255",
    )
    assert got == expected, f"CreateGlossary with a 256-character token answered {got!r}, expected {expected!r}"
    assert _glossary_ids(glue, name) == [], "a glossary of that name exists after the refused create"

    first = glue.create_glossary(Name=name, ClientToken=token)
    glossary_id = first["Id"]
    assert _GLOSSARY_ID.fullmatch(glossary_id), f"CreateGlossary returned an Id of length {len(glossary_id)} outside [a-z0-9]{{1,36}}"
    ctx.on_cleanup(_teardown(lambda: glue.delete_glossary(Identifier=glossary_id), "EntityNotFoundException"))

    deadline = time.monotonic() + 60
    while (listed := _glossary_ids(glue, name)) != [glossary_id]:
        if time.monotonic() > deadline:
            raise AssertionError(f"ListGlossaries lists {len(listed)} glossaries of that name, expected exactly one")
        time.sleep(1.0)
    fetched = glue.get_glossary(Identifier=glossary_id)
    assert fetched["Name"] == name, f"GetGlossary Name was {fetched.get('Name')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
