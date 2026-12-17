"""glossary-term-long-description-over-4096-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "glossary-term-long-description-over-4096-rejected"
GROUP = "glossary-limits"
SERVICES = ["glue"]

_LIMIT = 4096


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


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; a success raises, quoting the response."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _term_names(glue, glossary_id: str) -> set:
    names, token = set(), None
    while True:
        page = glue.list_glossary_terms(GlossaryIdentifier=glossary_id, **({"NextToken": token} if token else {}))
        names.update(item["Name"] for item in page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return names


def _listed(ctx, read, want: str) -> set:
    """Re-list until ``want`` appears, within the check's remaining time; raise otherwise."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(10.0, min(60.0, left - 30.0)))
    while True:
        names = read()
        if want in names:
            return names
        if time.monotonic() > deadline:
            raise AssertionError(f"{want!r} never appeared in the listing; last read held {len(names)} name(s)")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A glossary term's LongDescription of exactly 4096 bytes is stored whole, and one byte more
    is refused with InvalidInputException, creating no term.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_CreateGlossaryTerm.html
    """
    glue = ctx.client("glue")

    glossary = glue.create_glossary(Name=ctx.unique_name("sim2real-gls-long-"))
    glossary_id = glossary["Id"]
    ctx.on_cleanup(_teardown(lambda: glue.delete_glossary(Identifier=glossary_id), "EntityNotFoundException"))

    at_limit = ("Net revenue is gross revenue minus returns and discounts. " * 80)[:_LIMIT]
    kept_name = ctx.unique_name("sim2real-term-at-limit-")
    kept = glue.create_glossary_term(GlossaryIdentifier=glossary_id, Name=kept_name, LongDescription=at_limit)
    kept_id = kept["Id"]
    ctx.on_cleanup(_teardown(lambda: glue.delete_glossary_term(Identifier=kept_id), "EntityNotFoundException"))

    stored = glue.get_glossary_term(Identifier=kept_id)
    assert stored["LongDescription"] == at_limit, (
        f"a {_LIMIT}-byte LongDescription read back as {len(stored.get('LongDescription') or '')} bytes"
    )
    assert stored["GlossaryId"] == glossary_id, "the stored term names a different glossary than it was created in"

    over_name = ctx.unique_name("sim2real-term-over-limit-")
    code, message = _refusal(
        lambda: glue.create_glossary_term(
            GlossaryIdentifier=glossary_id, Name=over_name, LongDescription=at_limit + "x"
        )
    )
    assert code == "InvalidInputException", f"a {_LIMIT + 1}-byte LongDescription was refused with {code!r}"
    expected = (
        "1 validation error detected: Value at 'longDescription' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_LIMIT}"
    )
    assert message == expected, f"the refusal message was {message!r}, expected {expected!r}"

    names = _listed(ctx, lambda: _term_names(glue, glossary_id), kept_name)
    assert over_name not in names, "the refused term is listed in its glossary"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
