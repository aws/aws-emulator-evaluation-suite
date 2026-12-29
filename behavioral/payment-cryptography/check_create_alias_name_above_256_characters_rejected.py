"""create-alias-name-above-256-characters-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-alias-name-above-256-characters-rejected"
GROUP = "alias-naming"
SERVICES = ["payment-cryptography"]

_NAME_MAX = 256


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that tolerates only the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """``(code, message)`` of a refused call; an accepted call raises with its result."""
    try:
        answer = call()
    except ClientError as exc:
        error = exc.response.get("Error", {})
        return error.get("Code"), error.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _padded(stem: str, length: int) -> str:
    """``stem`` extended with path segments of name characters to exactly ``length`` characters."""
    name = stem + "/"
    while len(name) < length:
        name += "x" if len(name) % 40 else "/"
    return name[:length]


def _names_under(ctx, pc, stem: str, expected: str) -> set:
    """Alias names starting with ``stem``, read across all pages once ``expected`` is listed."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    while True:
        names = set()
        for page in pc.get_paginator("list_aliases").paginate():
            names.update(a["AliasName"] for a in page["Aliases"] if a["AliasName"].startswith(stem))
        if expected in names:
            return names
        if time.monotonic() > deadline:
            raise AssertionError(f"ListAliases never listed the {len(expected)}-character alias; saw {sorted(names)!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An alias name of exactly 256 characters is accepted and reads back whole, and one character
    more is refused with a ValidationException naming the length bound, creating nothing.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/APIReference/API_CreateAlias.html
    """
    pc = ctx.client("payment-cryptography")
    stem = f"alias/{ctx.unique_name('sim2real-long-')}"
    at_limit = _padded(stem, _NAME_MAX)
    past_limit = _padded(stem + "p", _NAME_MAX + 1)
    assert (len(at_limit), len(past_limit)) == (_NAME_MAX, _NAME_MAX + 1), "name lengths were miscounted"

    created = pc.create_alias(AliasName=at_limit)["Alias"]
    ctx.on_cleanup(_teardown(lambda a=at_limit: pc.delete_alias(AliasName=a), "ResourceNotFoundException"))
    assert created == {"AliasName": at_limit}, f"CreateAlias at {_NAME_MAX} characters answered {created!r}"
    read = pc.get_alias(AliasName=at_limit)["Alias"]
    assert read == {"AliasName": at_limit}, f"GetAlias of the {_NAME_MAX}-character alias reads {read!r}"

    def over_limit_create():
        made = pc.create_alias(AliasName=past_limit)
        ctx.on_cleanup(_teardown(lambda a=past_limit: pc.delete_alias(AliasName=a), "ResourceNotFoundException"))
        return made

    got = _refusal(over_limit_create)
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{past_limit}' at 'aliasName' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_NAME_MAX}",
    ), f"CreateAlias at {_NAME_MAX + 1} characters answered {got!r}"

    names = _names_under(ctx, pc, stem, at_limit)
    assert names == {at_limit}, f"aliases under this run's stem are {sorted(names)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
