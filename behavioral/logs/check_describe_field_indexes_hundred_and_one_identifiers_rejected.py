"""describe-field-indexes-hundred-and-one-identifiers-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-field-indexes-hundred-and-one-identifiers-rejected"
GROUP = "validation"
SERVICES = ["logs"]

_FIELD = "orderRef"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _undo(call, missing: str):
    def undo() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise

    return undo


def _indexed(logs, identifiers: list) -> list:
    answer = logs.describe_field_indexes(logGroupIdentifiers=identifiers, indexCategories=["CUSTOM"])
    return sorted(i["fieldIndexName"] for i in answer["fieldIndexes"])


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "concern:data-plane",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """DescribeFieldIndexes takes up to 100 log group identifiers and reports the custom index
    built from ingested events; 101 identifiers are refused instead of answered.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-fidx-")
    stream = "orders"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    logs.put_index_policy(logGroupIdentifier=group, policyDocument=json.dumps({"Fields": [_FIELD]}))
    ctx.on_cleanup(
        _undo(lambda: logs.delete_index_policy(logGroupIdentifier=group), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    base = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[
            {"timestamp": base + n, "message": json.dumps({_FIELD: f"o-{n}", "qty": n})}
            for n in range(5)
        ],
    )

    # The index is discovered by a background scan of ingested events; wait for it to appear.
    deadline = time.monotonic() + 240
    single = _indexed(logs, [group])
    pause = 1
    while _FIELD not in single:
        assert time.monotonic() < deadline, f"no CUSTOM index after 240 s; saw {single!r}"
        time.sleep(pause)
        pause = min(pause * 2, 20)
        single = _indexed(logs, [group])
    assert single == [_FIELD], f"one identifier reported indexes {single!r}, expected [{_FIELD!r}]"

    full = _indexed(logs, [group] * 100)
    assert set(full) == {_FIELD}, f"100 identifiers reported indexes {full!r}, expected {_FIELD!r}"

    got = _refusal(lambda: _indexed(logs, [group] * 101))
    assert got == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'logGroupIdentifiers' failed to satisfy constraint: "
        "Member must have length less than or equal to 100",
    ), f"101 identifiers gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
