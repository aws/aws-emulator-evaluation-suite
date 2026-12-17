"""create-glossary-term-client-token-over-255-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-glossary-term-client-token-over-255-rejected"
GROUP = "business-context"
SERVICES = ["glue"]

# Glossary and glossary term ids: 1-36 lowercase alphanumerics.
_ID = re.compile(r"[a-z0-9]{1,36}")


def _undo(call, *gone: str):
    """Teardown wrapper: swallow only the resource's own not-found codes."""

    def _go() -> None:
        try:
            call()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone:
                raise

    return _go


def _refused(call) -> tuple[str, str]:
    """(code, message) of the refusal; a call that goes through fails the check."""
    try:
        out = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _terms(glue, glossary: str) -> list[tuple[str, str]]:
    """(Name, Id) of every term in ``glossary``, across pages, sorted."""
    found: list[tuple[str, str]] = []
    token = None
    while True:
        page = glue.list_glossary_terms(GlossaryIdentifier=glossary, MaxResults=100,
                                        **({"NextToken": token} if token else {}))
        found.extend((t["Name"], t["Id"]) for t in page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return sorted(found)


def _drop_glossary(glue, glossary: str) -> None:
    """Delete the glossary, waiting out the ConflictException its just-deleted terms still cause."""
    pause = 2.0
    for attempt in range(10):
        try:
            glue.delete_glossary(Identifier=glossary)
            return
        except ClientError as err:
            code = err.response["Error"]["Code"]
            if code == "EntityNotFoundException":
                return
            if code != "ConflictException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _listing(glue, glossary: str, want: list) -> list:
    """The glossary's terms once they equal ``want``; the last listing after 60 s otherwise."""
    deadline = time.monotonic() + 60.0
    while True:
        seen = _terms(glue, glossary)
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateGlossaryTerm refuses a 256-character ClientToken and creates no term, while the same
    term with a 255-character token is created and is the glossary's only term.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/catalog-business-glossaries.html
    """
    glue = ctx.client("glue")
    glossary = glue.create_glossary(Name=ctx.unique_name("sim2real-tok-gloss-"))["Id"]
    ctx.on_cleanup(lambda: _drop_glossary(glue, glossary))
    assert _ID.fullmatch(glossary), f"CreateGlossary returned an Id of length {len(glossary)} off the id shape"

    term = "settlement window"
    seed = uuid.uuid4().hex
    fits = (seed * 8)[:255]
    too_long = fits + "x"

    got = _refused(lambda: glue.create_glossary_term(
        GlossaryIdentifier=glossary, Name=term, ClientToken=too_long))
    assert got == (
        "InvalidInputException",
        "1 validation error detected: Value at 'clientToken' failed to satisfy constraint: "
        "Member must have length less than or equal to 255",
    ), f"a 256-character ClientToken answered {got!r}"

    made = glue.create_glossary_term(GlossaryIdentifier=glossary, Name=term, ClientToken=fits)
    ctx.on_cleanup(_undo(lambda t=made["Id"]: glue.delete_glossary_term(Identifier=t),
                         "EntityNotFoundException"))
    assert _ID.fullmatch(made["Id"]), (
        f"CreateGlossaryTerm returned an Id of length {len(made['Id'])} off the id shape"
    )
    assert (made["GlossaryId"], made["Name"]) == (glossary, term), (
        f"the 255-character token create answered GlossaryId match="
        f"{made.get('GlossaryId') == glossary} Name={made.get('Name')!r}"
    )

    # The converged listing holds exactly the one term, so the refused create added none.
    listed = _listing(glue, glossary, [(term, made["Id"])])
    assert listed == [(term, made["Id"])], (
        f"the glossary lists {len(listed)} term(s) named {[n for n, _ in listed]!r}, "
        "expected only the one created"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
