"""test-metric-filter-fifty-one-messages-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-metric-filter-fifty-one-messages-rejected"
GROUP = "metric-filter-test"
SERVICES = ["logs"]

#: TestEventMessages holds at most 50 messages.
_MAX_MESSAGES = 50
_PATTERN = '"sev=CRIT"'


def _messages(count: int) -> list[str]:
    """``count`` lines where every seventh one (1-based 7, 14, ...) carries the matched term."""
    return [
        f"line {n:03d} sev={'CRIT' if n % 7 == 0 else 'INFO'} unit=pump-{n % 4}"
        for n in range(1, count + 1)
    ]


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises as well."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """TestMetricFilter evaluates a pattern over 50 sample messages and reports exactly the matching
    ones by 1-based position, while 51 messages are refused outright with no partial evaluation.
    """
    logs = ctx.client("logs")

    at_limit = _messages(_MAX_MESSAGES)
    want = [(n, msg) for n, msg in enumerate(at_limit, start=1) if "sev=CRIT" in msg]
    matches = logs.test_metric_filter(filterPattern=_PATTERN, logEventMessages=at_limit)["matches"]
    got = [(m["eventNumber"], m["eventMessage"]) for m in matches]
    assert got == want, f"{_MAX_MESSAGES} messages matched {got!r}, expected {want!r}"
    assert all(m.get("extractedValues", {}) == {} for m in matches), (
        f"a quoted-term pattern extracts no values, got {[m.get('extractedValues') for m in matches]!r}"
    )

    over_limit = _messages(_MAX_MESSAGES + 1)
    code, message = _refusal(
        lambda: logs.test_metric_filter(filterPattern=_PATTERN, logEventMessages=over_limit)
    )
    expected = (
        "1 validation error detected: Value at 'logEventMessages' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_MAX_MESSAGES}"
    )
    assert (code, message) == ("InvalidParameterException", expected), (
        f"{_MAX_MESSAGES + 1} messages answered {code!r} {message!r}"
    )

    # The same pattern still evaluates afterwards: the refusal left nothing behind.
    again = logs.test_metric_filter(filterPattern=_PATTERN, logEventMessages=at_limit)["matches"]
    assert [(m["eventNumber"], m["eventMessage"]) for m in again] == want, (
        f"a repeat of the {_MAX_MESSAGES}-message test matched {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
