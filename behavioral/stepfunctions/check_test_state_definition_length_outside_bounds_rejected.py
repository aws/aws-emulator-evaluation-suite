"""test-state-definition-length-outside-bounds-rejected."""
from __future__ import annotations

import json

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-state-definition-length-outside-bounds-rejected"
GROUP = "test-state-validation"
SERVICES = ["stepfunctions"]

_CEILING = 1048576

_SUM_STATE = json.dumps(
    {
        "Type": "Pass",
        "Parameters": {"total.$": "States.MathAdd($.left, $.right)"},
        "End": True,
    }
)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted instead of refused: {result!r}")


def _padded(length: int) -> str:
    """The same state followed by trailing JSON whitespace up to ``length`` characters."""
    return _SUM_STATE + " " * (length - len(_SUM_STATE))


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """TestState runs a state whose definition is exactly 1048576 characters and refuses one
    character more or an empty definition, so the length bound is inclusive.
    """
    sfn = ctx.client("stepfunctions", config=Config(parameter_validation=False))
    operands = {"left": 17, "right": 25}

    at_limit = _padded(_CEILING)
    assert len(at_limit) == _CEILING, f"the padded definition is {len(at_limit)} characters"
    ran = sfn.test_state(definition=at_limit, input=json.dumps(operands))
    assert ran["status"] == "SUCCEEDED", f"the at-limit definition ended {ran['status']!r}: {ran!r}"
    total = json.loads(ran["output"])
    assert total == {"total": operands["left"] + operands["right"]}, (
        f"the at-limit definition produced {total!r}"
    )

    got = _refusal(
        lambda: sfn.test_state(definition=_padded(_CEILING + 1), input=json.dumps(operands))
    )
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'definition' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_CEILING}",
    )
    assert got == expected, f"a {_CEILING + 1}-character definition gave {got!r}, expected {expected!r}"

    got = _refusal(lambda: sfn.test_state(definition="", input=json.dumps(operands)))
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'definition' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1",
    )
    assert got == expected, f"an empty definition gave {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
