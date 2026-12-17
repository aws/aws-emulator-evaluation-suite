"""list-glossaries-item-agrees-with-get-glossary-after-update."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-glossaries-item-agrees-with-get-glossary-after-update"
GROUP = "relation"
SERVICES = ["glue"]

_FIELDS = ("Id", "Name", "Description", "CreatedAt", "UpdatedAt")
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


def _listed(glue, gid: str) -> dict | None:
    """The ListGlossaries item for ``gid``, following every page."""
    request: dict = {"MaxResults": 100}
    for _ in range(20):
        page = glue.list_glossaries(**request)
        for item in page.get("Items", []):
            if item["Id"] == gid:
                return item
        token = page.get("NextToken")
        if not token:
            return None
        request = {"MaxResults": 100, "NextToken": token}
    raise AssertionError("ListGlossaries still issued a NextToken after 20 pages")


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After a rename and a new description, the ListGlossaries summary and GetGlossary agree on
    Id, Name, Description, CreatedAt and UpdatedAt, both carry the updated values, CreatedAt is the
    one read before the update and UpdatedAt does not go back.
    """
    glue = ctx.client("glue")
    first_name = ctx.unique_name("sim2real-gloss-rel-")
    made = glue.create_glossary(Name=first_name, Description="terms before the rename")
    gid = made["Id"]
    assert GLOSSARY_ID.fullmatch(gid), (
        f"CreateGlossary returned an Id outside [a-z0-9]{{1,36}} ({len(gid)} chars)"
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_glossary(Identifier=gid),
                             "EntityNotFoundException"))
    before = glue.get_glossary(Identifier=gid)

    new_name = ctx.unique_name("sim2real-gloss-rel-renamed-")
    new_description = "terms after the rename"
    updated = glue.update_glossary(Identifier=gid, Name=new_name, Description=new_description)
    assert updated["Id"] == gid, "UpdateGlossary answered for a different glossary Id"

    # The summary may trail the update; wait until the two views agree on every field.
    deadline = time.monotonic() + 60
    while True:
        got = glue.get_glossary(Identifier=gid)
        item = _listed(glue, gid)
        if item is not None and all(item.get(f) == got.get(f) for f in _FIELDS):
            break
        if time.monotonic() > deadline:
            differing = [f for f in _FIELDS if item is None or item.get(f) != got.get(f)]
            raise AssertionError(
                f"ListGlossaries and GetGlossary still differ on {differing!r} "
                f"(listed: {item is not None})"
            )
        time.sleep(2)

    assert got["Name"] == new_name, f"GetGlossary Name is {got['Name']!r}, expected {new_name!r}"
    assert got["Description"] == new_description, (
        f"GetGlossary Description is {got['Description']!r}, expected {new_description!r}"
    )
    assert item["Name"] == new_name and item["Description"] == new_description, (
        f"the listed summary kept Name={item['Name']!r}, Description={item['Description']!r}"
    )
    assert got["CreatedAt"] == before["CreatedAt"], (
        f"the update moved CreatedAt from {before['CreatedAt']!r} to {got['CreatedAt']!r}"
    )
    assert got["UpdatedAt"] >= before["UpdatedAt"], (
        f"UpdatedAt went back from {before['UpdatedAt']!r} to {got['UpdatedAt']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
