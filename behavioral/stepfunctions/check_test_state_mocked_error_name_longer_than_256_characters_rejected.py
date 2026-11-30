"""test-state-mocked-error-name-longer-than-256-characters-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-state-mocked-error-name-longer-than-256-characters-rejected"
GROUP = "test_state"
SERVICES = ["stepfunctions"]

_MAX = 256
_PREFIX = "Fulfilment.Backorder"


def _error_name(total: int, last: str = "z") -> str:
    """An error name of ``total`` characters ending in ``last``."""
    return _PREFIX + "k" * (total - len(_PREFIX) - 1) + last


def _fan_out(caught: str) -> str:
    """A Parallel state whose Catch matches only the error named ``caught``."""
    return json.dumps({
        "Type": "Parallel",
        "Branches": [{"StartAt": "Pick", "States": {"Pick": {"Type": "Pass", "End": True}}}],
        "Catch": [{"ErrorEquals": [caught], "ResultPath": "$.failure", "Next": "Reorder"}],
        "End": True,
    })


def _refusal(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: status={answer.get('status')!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A mocked 256-character error is matched in full by a Catch on that exact name, one differing
    only in its last character is not caught, and a 257-character mocked error is refused."""
    sfn = ctx.client("stepfunctions")
    name = _error_name(_MAX)
    definition = _fan_out(name)
    order = {"sku": "A-17", "qty": 3}

    caught = sfn.test_state(
        definition=definition, input=json.dumps(order),
        mock={"errorOutput": {"error": name, "cause": "warehouse empty"}},
    )
    assert caught["status"] == "CAUGHT_ERROR", (
        f"the Catch on the {_MAX}-character name should take the error, got {caught.get('status')!r}"
    )
    assert caught.get("nextState") == "Reorder", f"nextState was {caught.get('nextState')!r}"
    out = json.loads(caught["output"])
    assert out == {**order, "failure": {"Error": name, "Cause": "warehouse empty"}}, (
        f"Catch output should keep the input and add the error at $.failure, got {out!r}"
    )

    near = _error_name(_MAX, last="y")
    missed = sfn.test_state(
        definition=definition, input=json.dumps(order),
        mock={"errorOutput": {"error": near, "cause": "warehouse empty"}},
    )
    assert missed["status"] == "FAILED", (
        f"an error differing in character {_MAX} must not be caught, got {missed.get('status')!r}"
    )
    assert missed.get("error") == near, (
        f"the uncaught error should be reported as sent ({len(near)} chars), "
        f"got {len(missed.get('error') or '')} chars"
    )

    too_long = _error_name(_MAX + 1)
    got = _refusal(lambda: sfn.test_state(
        definition=definition, input=json.dumps(order),
        mock={"errorOutput": {"error": too_long, "cause": "warehouse empty"}},
    ))
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'mock.errorOutput.error' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_MAX}",
    )
    assert got == expected, f"a {_MAX + 1}-character mocked error: expected {expected!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
