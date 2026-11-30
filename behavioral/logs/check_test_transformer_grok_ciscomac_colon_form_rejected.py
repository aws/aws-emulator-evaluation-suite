"""test-transformer-grok-ciscomac-colon-form-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-transformer-grok-ciscomac-colon-form-rejected"
GROUP = "transformation"
SERVICES = ["logs"]

_CONFIG = [{"grok": {"match": "%{CISCOMAC:MacAddress}"}}]
_NO_CAPTURE = "Grok pattern was unable to capture any fields"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """CISCOMAC captures a dotted 4-4-4 hexadecimal MAC in either case, and refuses the
    colon-separated, non-hexadecimal and truncated forms of the same address.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Configurable.html
    """
    logs = ctx.client("logs")

    dotted = ["0123.4567.89AB", "0123.4567.89ab"]
    records = logs.test_transformer(transformerConfig=_CONFIG, logEventMessages=dotted)[
        "transformedLogs"
    ]
    by_number = {r["eventNumber"]: r for r in records}
    assert sorted(by_number) == [1, 2], (
        f"two dotted MACs sent, transformed event numbers were {sorted(by_number)!r}"
    )
    for number, mac in enumerate(dotted, start=1):
        fields = json.loads(by_number[number]["transformedEventMessage"])
        assert fields == {"MacAddress": mac}, (
            f"event {number} ({mac!r}) parsed to {fields!r}, expected the MAC captured as given"
        )

    for refused in ("01:23:45:67:89:AB", "0123.4567.89ZZ", "0123.4567"):
        got = _refusal(lambda m=refused: logs.test_transformer(
            transformerConfig=_CONFIG, logEventMessages=[m]
        ))
        assert got == ("InvalidParameterException", _NO_CAPTURE), (
            f"CISCOMAC on {refused!r} answered {got!r}, "
            f"expected ('InvalidParameterException', {_NO_CAPTURE!r})"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
