"""test-metric-filter-empty-event-message-rejected."""

from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-metric-filter-empty-event-message-rejected"
GROUP = "metric-filter-validation"
SERVICES = ["logs"]

PATTERN = "[verb, code]"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """TestMetricFilter matches a space-delimited pattern only on messages with enough fields, the
    last field taking the rest of the line, and refuses a batch holding an empty message.
    """
    logs = ctx.client("logs")
    # The empty message goes unvalidated by the SDK, and a server error is not re-sent.
    raw = ctx.client(
        "logs",
        config=Config(
            parameter_validation=False, retries={"total_max_attempts": 2, "mode": "standard"}
        ),
    )

    batch = ["x", "GET 200", "PUT 503 extra"]
    matches = logs.test_metric_filter(filterPattern=PATTERN, logEventMessages=batch)["matches"]
    got = {m["eventNumber"]: (m["eventMessage"], m.get("extractedValues", {})) for m in matches}
    want = {
        2: ("GET 200", {"$verb": "GET", "$code": "200"}),
        # The last field of a space-delimited pattern takes the rest of the line.
        3: ("PUT 503 extra", {"$verb": "PUT", "$code": "503 extra"}),
    }
    assert got == want, f"the pattern matched {got!r}, want {want!r}"

    one = logs.test_metric_filter(filterPattern="x", logEventMessages=["x"])["matches"]
    assert [(m["eventNumber"], m["eventMessage"]) for m in one] == [(1, "x")], (
        f"a one-character message matched as {one!r}, want event 1 'x'"
    )

    code, msg = _refusal(
        lambda: raw.test_metric_filter(filterPattern=PATTERN, logEventMessages=["GET 200", ""])
    )
    expected = (
        "1 validation error detected: Value at 'logEventMessages' failed to satisfy constraint: "
        "Member must satisfy constraint: [Member must have length greater than or equal to 1]"
    )
    assert (code, msg) == ("InvalidParameterException", expected), (
        f"an empty second message gave {(code, msg)!r}, "
        f"want {('InvalidParameterException', expected)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
