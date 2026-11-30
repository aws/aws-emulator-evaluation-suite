"""test-state-inspection-level-outside-enum-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-state-inspection-level-outside-enum-rejected"
GROUP = "negative-classes"
SERVICES = ["stepfunctions"]

_STATE = json.dumps({"Type": "Pass", "Parameters": {"doubled.$": "States.MathAdd($.n, $.n)"}, "End": True})


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted although it should be refused: {answer!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TestState refuses an inspectionLevel outside INFO, DEBUG and TRACE; the same state at
    DEBUG runs and reports its Parameters result, which INFO leaves out of the answer.
    """
    sfn = ctx.client("stepfunctions")
    payload = json.dumps({"n": 21})

    got = _refusal(lambda: sfn.test_state(definition=_STATE, input=payload, inspectionLevel="VERBOSE"))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value 'VERBOSE' at 'inspectionLevel' failed to satisfy "
        "constraint: Member must satisfy enum value set: [TRACE, INFO, DEBUG]",
    ), f"an unlisted inspectionLevel was answered with {got!r}"

    debug = sfn.test_state(definition=_STATE, input=payload, inspectionLevel="DEBUG")
    assert debug["status"] == "SUCCEEDED", f"the DEBUG run ended {debug['status']!r}: {debug.get('cause')!r}"
    assert json.loads(debug["output"]) == {"doubled": 42}, f"the DEBUG run output {debug['output']!r}"
    after_params = json.loads(debug["inspectionData"]["afterParameters"])
    assert after_params == {"doubled": 42}, f"DEBUG reported afterParameters {after_params!r}"

    info = sfn.test_state(definition=_STATE, input=payload, inspectionLevel="INFO")
    assert json.loads(info["output"]) == {"doubled": 42}, f"the INFO run output {info['output']!r}"
    assert "afterParameters" not in info.get("inspectionData", {}), (
        f"INFO returned data-processing detail: {sorted(info.get('inspectionData', {}))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
