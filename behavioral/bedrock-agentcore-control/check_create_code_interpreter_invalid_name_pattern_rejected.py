"""create-code-interpreter-invalid-name-pattern-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-code-interpreter-invalid-name-pattern-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]

_NAME_PATTERN = "[a-zA-Z][a-zA-Z0-9_]{0,47}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCodeInterpreter rejects a name containing a hyphen with ValidationException naming
    the offending value and the regular expression it must satisfy; a name of letters, digits
    and underscores is accepted.
    """
    bac = ctx.client("bedrock-agentcore-control")

    valid_name = _sandbox_name(ctx, "sim2realvalidci")
    created = bac.create_code_interpreter(
        name=valid_name, networkConfiguration={"networkMode": "SANDBOX"}
    )
    valid_id = created["codeInterpreterId"]
    ctx.on_cleanup(_teardown(lambda: bac.delete_code_interpreter(codeInterpreterId=valid_id),
                              "ResourceNotFoundException"))
    status = _wait_settled(ctx, lambda: bac.get_code_interpreter(codeInterpreterId=valid_id)["status"])
    assert status == "READY", f"the code interpreter with a valid name settled in {status!r}, expected READY"

    invalid_name = f"{valid_name}-bad"
    code, message = _refused(
        lambda: bac.create_code_interpreter(
            name=invalid_name, networkConfiguration={"networkMode": "SANDBOX"}
        )
    )
    assert code == "ValidationException", f"a hyphenated name gave code {code!r}, expected ValidationException"
    expected_message = (
        f"1 validation error detected: Value '{invalid_name}' at 'name' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: {_NAME_PATTERN}"
    )
    assert message == expected_message, f"expected message {expected_message!r}, got {message!r}"


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _wait_settled(ctx, read_status, *, cap_s: float = 180.0, interval_s: float = 3.0) -> str:
    """Poll the status until it leaves CREATING; return the settled status."""
    deadline = time.monotonic() + _budget_s(ctx, cap_s)
    status = read_status()
    while status == "CREATING":
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"run budget ended while the code interpreter was {status!r}")
            raise AssertionError(f"the code interpreter stayed {status!r} past {cap_s}s")
        time.sleep(interval_s)
        status = read_status()
    return status


def _sandbox_name(ctx, prefix: str) -> str:
    raw = ctx.unique_name(prefix)
    letters_only = "".join(ch for ch in raw if ch.isalnum() or ch == "_")
    if not letters_only or not letters_only[0].isalpha():
        letters_only = "a" + letters_only
    return letters_only[:44]


def _refused(fn):
    """The (code, message) of the ClientError fn raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded with {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
