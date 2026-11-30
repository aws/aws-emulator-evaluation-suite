"""test-state-state-name-length-bounds-rejected."""
from __future__ import annotations

import json

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-state-state-name-length-bounds-rejected"
GROUP = "negative-classes"
SERVICES = ["stepfunctions"]

_LIMIT = 80


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the request to be refused; it returned {answer!r}")


def _machine(target: str) -> str:
    """A full definition whose second state, named ``target``, doubles the input's ``n``."""
    return json.dumps({
        "StartAt": "Entry",
        "States": {
            "Entry": {"Type": "Pass", "Next": target},
            target: {
                "Type": "Pass",
                "Parameters": {"doubled.$": "States.MathAdd($.n, $.n)"},
                "Next": "Done",
            },
            "Done": {"Type": "Succeed"},
        },
    })


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TestState runs the state an 80-character stateName selects from a full definition, and
    refuses a stateName of 81 characters or none at validation.
    """
    sfn = ctx.client("stepfunctions")
    loose = ctx.client("stepfunctions", config=Config(parameter_validation=False))

    longest = "S" * _LIMIT
    definition = _machine(longest)

    # Positive control: the named state, not StartAt, is the one executed.
    ran = sfn.test_state(definition=definition, stateName=longest, input=json.dumps({"n": 21}))
    assert ran["status"] == "SUCCEEDED", f"TestState status was {ran['status']!r}: {ran!r}"
    assert json.loads(ran["output"]) == {"doubled": 42}, f"state output was {ran['output']!r}"
    assert ran.get("nextState") == "Done", f"nextState was {ran.get('nextState')!r}, expected 'Done'"

    over = "S" * (_LIMIT + 1)
    got = _refused(lambda: loose.test_state(
        definition=_machine(longest), stateName=over, input=json.dumps({"n": 21})))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'stateName' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_LIMIT}",
    ), f"an {_LIMIT + 1}-character stateName was answered {got!r}"

    got = _refused(lambda: loose.test_state(
        definition=definition, stateName="", input=json.dumps({"n": 21})))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'stateName' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1",
    ), f"an empty stateName was answered {got!r}"

    # The same definition is unchanged by the refusals and still tests at the limit.
    again = sfn.test_state(definition=definition, stateName=longest, input=json.dumps({"n": 5}))
    assert json.loads(again["output"]) == {"doubled": 10}, f"repeat output was {again['output']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
