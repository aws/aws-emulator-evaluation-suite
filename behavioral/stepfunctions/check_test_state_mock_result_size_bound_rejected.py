"""test-state-mock-result-size-bound-rejected."""
from __future__ import annotations

import json

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-state-mock-result-size-bound-rejected"
GROUP = "negative-classes"
SERVICES = ["stepfunctions"]

_RESULT_MAX = 262144
# Three branches, matching the mocked array; unmocked, the second element would be "branch-2".
_PARALLEL = json.dumps({
    "Type": "Parallel",
    "Branches": [
        {"StartAt": f"B{i}", "States": {f"B{i}": {"Type": "Pass", "Result": f"branch-{i}", "End": True}}}
        for i in (1, 2, 3)
    ],
    "ResultSelector": {"branches.$": "States.ArrayLength($)", "head.$": "$[1]"},
    "End": True,
})


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal; an accepted request raises with its response."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted where AWS refuses it: {str(resp)[:300]}")


def _array_of_length(chars: int) -> str:
    """A compact three-element JSON array exactly ``chars`` characters long."""
    tail = ["second", "third"]
    overhead = len(json.dumps(["", *tail], separators=(",", ":")))
    text = json.dumps(["p" * (chars - overhead), *tail], separators=(",", ":"))
    assert len(text) == chars, f"built a {len(text)}-character result, wanted {chars}"
    return text


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TestState feeds a mocked Parallel result of exactly 262144 bytes through the state's
    ResultSelector, and refuses one byte more, counting UTF-8 bytes rather than characters.
    """
    sfn = ctx.client("stepfunctions")
    lax = ctx.client("stepfunctions", config=Config(parameter_validation=False))

    small = sfn.test_state(definition=_PARALLEL, input="{}",
                           mock={"result": _array_of_length(64)})
    assert small["status"] == "SUCCEEDED", f"small mock status {small['status']!r}: {small!r}"
    assert json.loads(small["output"]) == {"branches": 3, "head": "second"}, (
        f"small mock output was {small['output']!r}"
    )

    at_limit = sfn.test_state(definition=_PARALLEL, input="{}",
                              mock={"result": _array_of_length(_RESULT_MAX)})
    assert at_limit["status"] == "SUCCEEDED", f"limit-size mock status {at_limit['status']!r}"
    assert json.loads(at_limit["output"]) == {"branches": 3, "head": "second"}, (
        f"limit-size mock output was {at_limit['output']!r}"
    )

    refusal = (
        "ValidationException",
        "1 validation error detected: Value at 'mock.result' failed to satisfy constraint: "
        f"Member must have size less than or equal to {_RESULT_MAX} bytes in UTF-8 encoding",
    )
    got = _refusal(lambda: lax.test_state(definition=_PARALLEL, input="{}",
                                          mock={"result": _array_of_length(_RESULT_MAX + 1)}))
    assert got == refusal, f"a {_RESULT_MAX + 1}-byte ASCII mock result was answered {got!r}"

    # The bound counts UTF-8 bytes: two-byte characters push a shorter string past it.
    wide = json.dumps(["\u00e9" * (_RESULT_MAX // 2), "second", "third"],
                      separators=(",", ":"), ensure_ascii=False)
    assert len(wide) < _RESULT_MAX < len(wide.encode("utf-8")), (
        f"multi-byte result has {len(wide)} characters and {len(wide.encode('utf-8'))} bytes"
    )
    got = _refusal(lambda: lax.test_state(definition=_PARALLEL, input="{}", mock={"result": wide}))
    assert got == refusal, (
        f"a {len(wide)}-character, {len(wide.encode('utf-8'))}-byte mock result was answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
