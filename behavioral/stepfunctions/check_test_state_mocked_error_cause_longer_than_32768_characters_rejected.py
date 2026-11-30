"""test-state-mocked-error-cause-longer-than-32768-characters-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-state-mocked-error-cause-longer-than-32768-characters-rejected"
GROUP = "test_state"
SERVICES = ["stepfunctions"]

_MAX = 32768
_CATCH_ALL = json.dumps({
    "Type": "Parallel",
    "Branches": [{"StartAt": "Settle", "States": {"Settle": {"Type": "Pass", "End": True}}}],
    "Catch": [{"ErrorEquals": ["States.ALL"], "ResultPath": "$.trouble", "Next": "Escalate"}],
    "End": True,
})


def _cause(total: int) -> str:
    """A cause of ``total`` characters whose head and tail differ, so a cut at either end shows."""
    return "begin:" + "m" * (total - len("begin:") - len(":end")) + ":end"


def _refusal(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: status={answer.get('status')!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A mocked error cause of exactly 32768 characters reaches the Catch's ResultPath unchanged,
    and a cause one character longer is refused with ValidationException."""
    sfn = ctx.client("stepfunctions")

    cause = _cause(_MAX)
    caught = sfn.test_state(
        definition=_CATCH_ALL, input='{"ticket": 41}',
        mock={"errorOutput": {"error": "Ledger.Mismatch", "cause": cause}},
    )
    assert caught["status"] == "CAUGHT_ERROR", f"expected CAUGHT_ERROR, got {caught.get('status')!r}"
    assert caught.get("nextState") == "Escalate", f"nextState was {caught.get('nextState')!r}"
    out = json.loads(caught["output"])
    assert out.get("ticket") == 41, f"Catch must keep the input beside $.trouble, got keys {sorted(out)!r}"
    trouble = out.get("trouble") or {}
    assert trouble.get("Error") == "Ledger.Mismatch", f"caught Error was {trouble.get('Error')!r}"
    got_cause = trouble.get("Cause") or ""
    assert got_cause == cause, (
        f"caught Cause should be the {_MAX}-character cause sent, got {len(got_cause)} chars "
        f"starting {got_cause[:12]!r} ending {got_cause[-8:]!r}"
    )

    got = _refusal(lambda: sfn.test_state(
        definition=_CATCH_ALL, input='{"ticket": 41}',
        mock={"errorOutput": {"error": "Ledger.Mismatch", "cause": _cause(_MAX + 1)}},
    ))
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'mock.errorOutput.cause' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_MAX}",
    )
    assert got == expected, f"a {_MAX + 1}-character mocked cause: expected {expected!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
