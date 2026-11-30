"""test-transformer-fifty-one-event-messages-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-transformer-fifty-one-event-messages-rejected"
GROUP = "validation"
SERVICES = ["logs"]

_PROCESSORS = [
    {"parseJSON": {}},
    {"addKeys": {"entries": [{"key": "stage", "value": "checked", "overwriteIfExists": False}]}},
]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _batch(count: int) -> list[str]:
    return [json.dumps({"seq": n, "note": f"line-{n}"}) for n in range(count)]


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:negative-classes",
    "concern:data-plane",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """TestTransformer runs a processor chain over up to 50 event messages, one output per input,
    and refuses a batch of 51 messages outright rather than transforming any of them.
    """
    logs = ctx.client("logs")

    accepted = logs.test_transformer(transformerConfig=_PROCESSORS, logEventMessages=_batch(50))
    outputs = accepted["transformedLogs"]
    assert len(outputs) == 50, f"50 messages produced {len(outputs)} transformed entries"
    by_number = {entry["eventNumber"]: entry for entry in outputs}
    assert sorted(by_number) == list(range(1, 51)), (
        f"event numbers were {sorted(by_number)!r}, expected 1..50"
    )
    for number, entry in sorted(by_number.items()):
        source = json.loads(entry["eventMessage"])
        shaped = json.loads(entry["transformedEventMessage"])
        assert source["seq"] == number - 1, (
            f"event {number} echoed source {source!r}, expected seq {number - 1}"
        )
        assert shaped == {"seq": number - 1, "note": f"line-{number - 1}", "stage": "checked"}, (
            f"event {number} was transformed to {shaped!r}"
        )

    got = _refusal(
        lambda: logs.test_transformer(transformerConfig=_PROCESSORS, logEventMessages=_batch(51))
    )
    assert got == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'logEventMessages' failed to satisfy constraint: "
        "Member must have length less than or equal to 50",
    ), f"51 messages gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
