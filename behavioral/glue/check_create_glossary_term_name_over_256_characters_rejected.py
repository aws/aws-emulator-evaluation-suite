"""create-glossary-term-name-over-256-characters-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-glossary-term-name-over-256-characters-rejected"
GROUP = "validation"
SERVICES = ["glue"]

_TOO_LONG = (
    "InvalidInputException",
    "1 validation error detected: Value at 'name' failed to satisfy constraint: "
    "Member must have length less than or equal to 256",
)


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


def _term_names(glue, glossary_id: str, want: int) -> list[str]:
    """The glossary's term names, polled until ``want`` of them are listed."""
    deadline = time.monotonic() + 60
    while True:
        items = glue.list_glossary_terms(GlossaryIdentifier=glossary_id, MaxResults=100).get("Items", [])
        names = [t["Name"] for t in items]
        if len(names) >= want:
            return names
        if time.monotonic() > deadline:
            raise AssertionError(f"ListGlossaryTerms listed {len(names)} terms after 60 s, expected {want}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateGlossaryTerm counts Name in characters: 256 accepted, 257 refused with
    InvalidInputException, and 200 four-byte characters (800 bytes) accepted and read back whole.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_CreateGlossaryTerm.html
    """
    glue = ctx.client("glue")
    glossary = glue.create_glossary(Name=ctx.unique_name("sim2real-gtlen-"))
    glossary_id = glossary["Id"]
    assert re.fullmatch(r"[a-z0-9]{1,36}", glossary_id), f"CreateGlossary returned a malformed Id {glossary_id!r}"
    ctx.on_cleanup(_teardown(lambda: glue.delete_glossary(Identifier=glossary_id), "EntityNotFoundException"))

    at_limit = ("Ledger" + ctx.unique_name("t")).ljust(256, "x")
    wide = "\U0001F4D8" * 200
    created = {}
    for label, name in (("at_limit", at_limit), ("wide", wide)):
        term = glue.create_glossary_term(GlossaryIdentifier=glossary_id, Name=name)
        assert re.fullmatch(r"[a-z0-9]{1,36}", term["Id"]), (
            f"CreateGlossaryTerm returned a malformed Id {term['Id']!r} for the {label} term"
        )
        ctx.on_cleanup(_teardown(lambda t=term["Id"]: glue.delete_glossary_term(Identifier=t),
                                 "EntityNotFoundException"))
        created[label] = term["Id"]
        read = glue.get_glossary_term(Identifier=term["Id"])["Name"]
        assert read == name, f"the {label} term read back {len(read)} characters, expected {len(name)}"
    assert len(wide.encode("utf-8")) == 800, "the wide name is not 800 UTF-8 bytes"

    over = _refusal(lambda: glue.create_glossary_term(GlossaryIdentifier=glossary_id, Name=at_limit + "x"))
    assert over == _TOO_LONG, f"a 257-character Name answered {over!r}, expected {_TOO_LONG!r}"
    wide_over = _refusal(
        lambda: glue.create_glossary_term(GlossaryIdentifier=glossary_id, Name=wide + "\U0001F4D8" * 57)
    )
    assert wide_over == _TOO_LONG, f"a 257-character wide Name answered {wide_over!r}, expected {_TOO_LONG!r}"

    names = _term_names(glue, glossary_id, 2)
    assert sorted(names) == sorted([at_limit, wide]), (
        f"the glossary lists {len(names)} terms with lengths {sorted(len(n) for n in names)}, "
        "expected only the 256- and 200-character terms"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
