"""test-state-context-over-262144-bytes-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-state-context-over-262144-bytes-rejected"
GROUP = "negative-classes"
SERVICES = ["stepfunctions"]

_CONTEXT_LIMIT = 262144

# A Parallel state answered by a mock: nothing runs, and its ResultSelector reads the context object.
_STATE = json.dumps(
    {
        "Type": "Parallel",
        "ResultSelector": {"run.$": "$$.Execution.Name", "mocked.$": "$[0].mocked"},
        "Branches": [{"StartAt": "Inner", "States": {"Inner": {"Type": "Pass", "End": True}}}],
        "End": True,
    }
)
_MOCK = {"result": json.dumps([{"mocked": True}])}


def _context_of_length(run_name: str, size: int, pad: str = "p") -> str:
    """A context object naming ``run_name`` whose UTF-8 encoding is exactly ``size`` bytes."""
    shell = {"Execution": {"Name": run_name, "Input": {"pad": ""}}}
    room = size - len(json.dumps(shell, separators=(",", ":")).encode())
    width = len(pad.encode())
    shell["Execution"]["Input"]["pad"] = pad * (room // width) + "p" * (room % width)
    text = json.dumps(shell, separators=(",", ":"), ensure_ascii=False)
    assert len(text.encode()) == size, f"built a context of {len(text.encode())} bytes, wanted {size}"
    return text


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted although it should be refused: {answer.get('status')!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TestState accepts a context of exactly 262144 UTF-8 bytes and resolves $$ paths from it,
    and refuses one byte more, also when multibyte text keeps it under 262144 characters.
    """
    sfn = ctx.client("stepfunctions")
    run_name = ctx.unique_name("sim2real-ctx-")

    at_limit = sfn.test_state(
        definition=_STATE,
        input="{}",
        inspectionLevel="DEBUG",
        mock=_MOCK,
        context=_context_of_length(run_name, _CONTEXT_LIMIT),
    )
    assert at_limit["status"] == "SUCCEEDED", (
        f"the 262144-byte context run ended {at_limit['status']!r}: {at_limit.get('cause')!r}"
    )
    selected = json.loads(at_limit["inspectionData"]["afterResultSelector"])
    assert selected == {"run": run_name, "mocked": True}, f"the ResultSelector produced {selected!r}"
    assert json.loads(at_limit["output"]) == selected, f"the state output {at_limit['output']!r}"

    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'context' failed to satisfy constraint: "
        f"Member must have size less than or equal to {_CONTEXT_LIMIT} bytes in UTF-8 encoding",
    )
    multibyte = _context_of_length(run_name, _CONTEXT_LIMIT + 1, pad="\u00e9")
    assert len(multibyte) < _CONTEXT_LIMIT, f"the multibyte context holds {len(multibyte)} characters"
    for label, text in (
        ("262145 ASCII bytes", _context_of_length(run_name, _CONTEXT_LIMIT + 1)),
        (f"262145 bytes in {len(multibyte)} characters", multibyte),
    ):
        got = _refusal(
            lambda t=text: sfn.test_state(
                definition=_STATE, input="{}", inspectionLevel="DEBUG", mock=_MOCK, context=t
            )
        )
        assert got == expected, f"a context of {label} was answered with {got!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
