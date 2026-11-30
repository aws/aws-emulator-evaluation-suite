"""test-state-variables-over-262144-utf8-bytes-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-state-variables-over-262144-utf8-bytes-rejected"
GROUP = "test_state"
SERVICES = ["stepfunctions"]

_MAX_BYTES = 262144
# The JSONata Pass reports how many characters its variable holds, so a value cut short shows.
_MEASURE = json.dumps(
    {"QueryLanguage": "JSONata", "Type": "Pass", "Output": "{% $length($blob) %}", "End": True}
)
_EMPTY_DOC = len(json.dumps({"blob": ""}))


def _document(value: str) -> str:
    return json.dumps({"blob": value}, ensure_ascii=False)


def _utf8(text: str) -> int:
    return len(text.encode("utf-8"))


def _refusal(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: status={answer.get('status')!r}")


def _measured(sfn, value: str) -> int:
    ran = sfn.test_state(definition=_MEASURE, input="{}", variables=_document(value))
    assert ran["status"] == "SUCCEEDED", (
        f"a {_utf8(_document(value))}-byte variables document should run, got {ran.get('status')!r} "
        f"error {ran.get('error')!r} cause {ran.get('cause')!r}"
    )
    return json.loads(ran["output"])


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """TestState bounds `variables` at 262144 UTF-8 bytes, not characters: documents of exactly that
    many bytes run with the whole value visible, and one byte more is refused, multi-byte or not."""
    sfn = ctx.client("stepfunctions")
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'variables' failed to satisfy constraint: "
        f"Member must have size less than or equal to {_MAX_BYTES} bytes in UTF-8 encoding",
    )

    ascii_value = "q" * (_MAX_BYTES - _EMPTY_DOC)
    assert _utf8(_document(ascii_value)) == _MAX_BYTES, "ASCII document is not at the byte limit"
    seen = _measured(sfn, ascii_value)
    assert seen == len(ascii_value), f"the state saw {seen!r} characters, expected {len(ascii_value)}"

    # Two bytes per character: at the byte limit with about half as many characters.
    wide_value = "é" * ((_MAX_BYTES - _EMPTY_DOC) // 2)
    assert _utf8(_document(wide_value)) == _MAX_BYTES, "two-byte document is not at the byte limit"
    seen = _measured(sfn, wide_value)
    assert seen == len(wide_value), f"the state saw {seen!r} characters, expected {len(wide_value)}"

    ascii_over = _document(ascii_value + "q")
    got = _refusal(lambda: sfn.test_state(definition=_MEASURE, input="{}", variables=ascii_over))
    assert got == expected, f"a {_utf8(ascii_over)}-byte ASCII document: expected {expected!r}, got {got!r}"

    wide_over = _document(wide_value + "q")
    assert len(wide_over) < _MAX_BYTES < _utf8(wide_over), "two-byte document is not over by bytes only"
    got = _refusal(lambda: sfn.test_state(definition=_MEASURE, input="{}", variables=wide_over))
    assert got == expected, (
        f"a document of {len(wide_over)} characters but {_utf8(wide_over)} bytes: "
        f"expected {expected!r}, got {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
