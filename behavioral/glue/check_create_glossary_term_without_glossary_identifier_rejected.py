"""create-glossary-term-without-glossary-identifier-rejected."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-glossary-term-without-glossary-identifier-rejected"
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


def _term_names(glue, glossary_id: str) -> list[str]:
    names: list[str] = []
    kwargs = {"GlossaryIdentifier": glossary_id}
    for _ in range(20):
        page = glue.list_glossary_terms(**kwargs)
        names.extend(t["Name"] for t in page.get("Items", []))
        if not page.get("NextToken"):
            return sorted(names)
        kwargs["NextToken"] = page["NextToken"]
    raise AssertionError("ListGlossaryTerms kept paging past 20 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateGlossaryTerm with no GlossaryIdentifier is refused and adds no term, while the same
    request naming the glossary creates a term that the glossary then lists.
    """
    glue = ctx.client("glue")
    raw = ctx.client("glue", config=Config(parameter_validation=False))

    glossary = glue.create_glossary(Name=ctx.unique_name("sim2real-noglossid-"), Description="sim2real")
    glossary_id = glossary["Id"]
    assert _GLOSSARY_ID.fullmatch(glossary_id), f"CreateGlossary returned an Id of length {len(glossary_id)} outside [a-z0-9]{{1,36}}"
    ctx.on_cleanup(_teardown(lambda: glue.delete_glossary(Identifier=glossary_id), "EntityNotFoundException"))

    term = ctx.unique_name("sim2real-term-")
    got = _refusal(lambda: raw.create_glossary_term(Name=term, ShortDescription="orphan"))
    expected = (
        "InvalidInputException",
        "1 validation error detected: Value at 'glossaryIdentifier' failed to satisfy constraint: "
        "Member must not be null",
    )
    assert got == expected, f"CreateGlossaryTerm with no GlossaryIdentifier answered {got!r}, expected {expected!r}"

    assert _term_names(glue, glossary_id) == [], "the glossary lists a term after the refused create"

    made = glue.create_glossary_term(GlossaryIdentifier=glossary_id, Name=term, ShortDescription="kept")
    term_id = made["Id"]
    assert _GLOSSARY_ID.fullmatch(term_id), f"CreateGlossaryTerm returned an Id of length {len(term_id)} outside [a-z0-9]{{1,36}}"
    ctx.on_cleanup(_teardown(lambda: glue.delete_glossary_term(Identifier=term_id), "EntityNotFoundException"))
    assert made["GlossaryId"] == glossary_id, "CreateGlossaryTerm returned a different GlossaryId"

    deadline = time.monotonic() + 60
    while _term_names(glue, glossary_id) != [term]:
        if time.monotonic() > deadline:
            raise AssertionError(f"the glossary lists {_term_names(glue, glossary_id)!r}, expected [{term!r}]")
        time.sleep(1.0)
    fetched = glue.get_glossary_term(Identifier=term_id)
    assert fetched["ShortDescription"] == "kept", f"stored ShortDescription was {fetched.get('ShortDescription')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
