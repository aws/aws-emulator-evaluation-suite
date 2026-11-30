"""test-state-error-caused-by-state-longer-than-80-characters-rejected."""
from __future__ import annotations

import json

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-state-error-caused-by-state-longer-than-80-characters-rejected"
GROUP = "test_state"
SERVICES = ["stepfunctions"]

_MAX = 80
# A branch state whose name is exactly the 80-character limit for state names.
_BRANCH_STATE = "Assemble" + "r" * (_MAX - len("Assemble"))
_DEFINITION = json.dumps({
    "Type": "Parallel",
    "Branches": [
        {"StartAt": _BRANCH_STATE, "States": {_BRANCH_STATE: {"Type": "Pass", "End": True}}},
        {"StartAt": "Pack", "States": {"Pack": {"Type": "Pass", "End": True}}},
    ],
    "End": True,
})
_MOCK = {"errorOutput": {"error": "Line.Jammed", "cause": "belt stopped"}}


def _refusal(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: status={answer.get('status')!r}")


def _length_refusal(bound: str, limit: int) -> tuple[str, str]:
    return (
        "ValidationException",
        "1 validation error detected: Value at 'stateConfiguration.errorCausedByState' failed to "
        f"satisfy constraint: Member must have length {bound} {limit}",
    )


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A mocked Parallel error attributed to an 80-character branch state runs to the mocked
    failure; an undeclared state, or a name of 81 characters or none, is refused."""
    sfn = ctx.client("stepfunctions")

    ran = sfn.test_state(
        definition=_DEFINITION, input="{}", mock=_MOCK,
        stateConfiguration={"errorCausedByState": _BRANCH_STATE},
    )
    assert ran["status"] == "FAILED", (
        f"the mocked error should fail the Parallel state, got {ran.get('status')!r} "
        f"error {ran.get('error')!r}"
    )
    assert (ran.get("error"), ran.get("cause")) == ("Line.Jammed", "belt stopped"), (
        f"expected the mocked error and cause, got {ran.get('error')!r} / {ran.get('cause')!r}"
    )

    # An 80-character name no branch declares: the accepted one above was resolved, not just measured.
    absent = "Assemble" + "t" * (_MAX - len("Assemble"))
    got = _refusal(lambda: sfn.test_state(
        definition=_DEFINITION, input="{}", mock=_MOCK,
        stateConfiguration={"errorCausedByState": absent},
    ))
    expected = (
        "ValidationException", "The ErrorCausedByState specified was not found in the state definition"
    )
    assert got == expected, f"an undeclared errorCausedByState: expected {expected!r}, got {got!r}"

    over = _BRANCH_STATE + "s"
    got = _refusal(lambda: sfn.test_state(
        definition=_DEFINITION, input="{}", mock=_MOCK,
        stateConfiguration={"errorCausedByState": over},
    ))
    expected = _length_refusal("less than or equal to", _MAX)
    assert got == expected, f"an {len(over)}-character errorCausedByState: expected {expected!r}, got {got!r}"

    # The SDK refuses an empty name before sending; the service's own minimum is what is graded.
    unchecked = ctx.client("stepfunctions", config=Config(parameter_validation=False))
    got = _refusal(lambda: unchecked.test_state(
        definition=_DEFINITION, input="{}", mock=_MOCK,
        stateConfiguration={"errorCausedByState": ""},
    ))
    expected = _length_refusal("greater than or equal to", 1)
    assert got == expected, f"an empty errorCausedByState: expected {expected!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
