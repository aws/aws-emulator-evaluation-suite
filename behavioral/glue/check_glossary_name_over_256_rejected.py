"""glossary-name-over-256-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "glossary-name-over-256-rejected"
GROUP = "glossary-limits"
SERVICES = ["glue"]

_MAX_NAME = 256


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


def _padded(base: str, size: int) -> str:
    return base + "q" * (size - len(base))


def _glossary_names(glue) -> set:
    names, token = set(), None
    while True:
        page = glue.list_glossaries(**({"NextToken": token} if token else {}))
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
    """CreateGlossary accepts a Name of exactly 256 bytes and keeps it whole, and refuses a
    257-byte Name with InvalidInputException without creating a glossary.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/catalog-business-glossaries.html
    """
    glue = ctx.client("glue")
    stem = ctx.unique_name("sim2real-gls-name-")

    full_name = _padded(stem + "-a", _MAX_NAME)
    made = glue.create_glossary(Name=full_name, Description="name at its documented maximum")
    made_id = made["Id"]
    ctx.on_cleanup(_teardown(lambda: glue.delete_glossary(Identifier=made_id), "EntityNotFoundException"))
    read = glue.get_glossary(Identifier=made_id)
    assert read["Name"] == full_name, f"a {_MAX_NAME}-byte name read back with {len(read['Name'])} bytes"

    too_long = _padded(stem + "-b", _MAX_NAME + 1)
    code, message = _refusal(lambda: glue.create_glossary(Name=too_long, Description="one byte past the maximum"))
    assert code == "InvalidInputException", f"a {_MAX_NAME + 1}-byte glossary name was refused with {code!r}"
    expected = (
        "1 validation error detected: Value at 'name' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_MAX_NAME}"
    )
    assert message == expected, f"the refusal message was {message!r}, expected {expected!r}"

    listed = _listed(ctx, lambda: _glossary_names(glue), full_name)
    assert too_long not in listed, "a glossary with the refused name is listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
