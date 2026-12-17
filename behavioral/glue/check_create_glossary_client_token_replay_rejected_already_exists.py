"""create-glossary-client-token-replay-rejected-already-exists."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-glossary-client-token-replay-rejected-already-exists"
GROUP = "idempotency"
SERVICES = ["glue"]


def _drop_glossary(glue, glossary_id: str):
    def undo() -> None:
        try:
            glue.delete_glossary(Identifier=glossary_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise

    return undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises, naming its result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _glossaries_named(glue, name: str) -> list:
    hits, token = [], None
    for _ in range(200):
        kwargs = {"MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        page = glue.list_glossaries(**kwargs)
        hits.extend(g for g in page.get("Items", []) if g.get("Name") == name)
        token = page.get("NextToken")
        if not token:
            return hits
    raise AssertionError("ListGlossaries still returned a NextToken after 200 pages")


def _wait_named(glue, name: str, budget_s: float = 60.0) -> list:
    deadline = time.monotonic() + budget_s
    while True:
        hits = _glossaries_named(glue, name)
        if hits:
            return hits
        if time.monotonic() > deadline:
            raise AssertionError(f"glossary {name!r} never appeared in ListGlossaries")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateGlossary resent with the same client token and identical parameters is refused as a
    duplicate name rather than replayed, and the first glossary stays the only one, unchanged.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/aws-glue-api-catalog-aws-glue-api-semantics.html
    """
    glue = ctx.client("glue")
    name = ctx.unique_name("sim2real-gloss-tok-")
    description = "Terms that describe order fulfilment"
    token = str(uuid.uuid4())

    first = glue.create_glossary(Name=name, Description=description, ClientToken=token)
    first_id = first["Id"]
    ctx.on_cleanup(_drop_glossary(glue, first_id))
    listed = _wait_named(glue, name)
    assert [g["Id"] for g in listed] == [first_id], (
        f"after the first create, ListGlossaries held {len(listed)} glossaries named {name!r}"
    )

    code, message = _refusal(
        lambda: glue.create_glossary(Name=name, Description=description, ClientToken=token)
    )
    assert code == "AlreadyExistsException", f"the same-token resend gave {code!r}: {message!r}"
    assert message.startswith("A glossary with name '") and message.endswith("' already exists."), (
        f"the same-token resend's AlreadyExistsException message was {message!r}"
    )

    after = _glossaries_named(glue, name)
    assert [g["Id"] for g in after] == [first_id], (
        f"the refused resend left {len(after)} glossaries named {name!r}"
    )
    stored = glue.get_glossary(Identifier=first_id)
    assert (stored["Name"], stored.get("Description")) == (name, description), (
        f"GetGlossary now holds Name/Description {stored['Name']!r}/{stored.get('Description')!r}"
    )

    other = f"{name}-b"
    second = glue.create_glossary(Name=other, Description=description, ClientToken=str(uuid.uuid4()))
    ctx.on_cleanup(_drop_glossary(glue, second["Id"]))
    assert second["Id"] != first_id and second["Name"] == other, (
        f"a create under a new name answered Name {second['Name']!r} "
        f"(same id as the first: {second['Id'] == first_id})"
    )
    got = glue.get_glossary(Identifier=second["Id"])
    assert got["Name"] == other, f"GetGlossary of the new-name glossary gave {got['Name']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
