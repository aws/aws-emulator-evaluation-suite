"""get-glossary-never-created-id-rejected."""
from __future__ import annotations

import re
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-glossary-never-created-id-rejected"
GROUP = "not-found"
SERVICES = ["glue"]


def _drop(undo):
    """A cleanup where only EntityNotFoundException means the glossary is already gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise

    return go


def _refusal(fn) -> tuple[str, str]:
    """(code, message) the call is refused with; an answer instead raises, quoting it."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to fail but answered {answer!r}")


def _listed_ids(glue) -> set[str]:
    ids: set[str] = set()
    token = None
    for _ in range(50):
        kwargs = {"MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        page = glue.list_glossaries(**kwargs)
        ids.update(g["Id"] for g in page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return ids
    raise AssertionError("ListGlossaries still paging after 50 pages")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetGlossary of a well-formed id that no glossary ever had is refused with
    EntityNotFoundException naming that id, while a live glossary of the same id shape resolves.
    """
    glue = ctx.client("glue")

    name = ctx.unique_name("sim2real-gloss-get-")
    made = glue.create_glossary(Name=name, Description="terms owned by this check")
    live_id = made["Id"]
    assert re.fullmatch(r"[a-z0-9]{1,36}", live_id), f"CreateGlossary returned Id {live_id!r}"
    ctx.on_cleanup(_drop(lambda gid=live_id: glue.delete_glossary(Identifier=gid)))

    got = glue.get_glossary(Identifier=live_id)
    assert (got.get("Id"), got.get("Name")) == (live_id, name), (
        f"GetGlossary of the live glossary returned Id/Name {got.get('Id')!r}/{got.get('Name')!r}"
    )

    alphabet = string.ascii_lowercase + string.digits
    absent_id = "".join(secrets.choice(alphabet) for _ in live_id)
    assert absent_id != live_id and len(absent_id) == len(live_id)
    code, message = _refusal(lambda: glue.get_glossary(Identifier=absent_id))
    assert code == "EntityNotFoundException" and absent_id in message, (
        f"GetGlossary of an id never created was refused with {(code, message)!r}"
    )
    assert message.startswith("Business glossary ") and message.endswith(" not found."), (
        f"GetGlossary of an id never created was refused with {(code, message)!r}"
    )

    # ListGlossaries may trail the create; read until the live glossary shows, for up to 30 s.
    stop = time.monotonic() + 30
    listed = _listed_ids(glue)
    while live_id not in listed and time.monotonic() < stop:
        time.sleep(2)
        listed = _listed_ids(glue)
    assert live_id in listed, "the live glossary is missing from ListGlossaries"
    assert absent_id not in listed, "the never-created id appears in ListGlossaries"

    again = glue.get_glossary(Identifier=live_id)
    assert again.get("Name") == name, (
        f"after the refused read the live glossary reads Name {again.get('Name')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
