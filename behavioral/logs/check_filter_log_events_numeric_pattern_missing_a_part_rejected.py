"""filter-log-events-numeric-pattern-missing-a-part-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-log-events-numeric-pattern-missing-a-part-rejected"
GROUP = "filter-pattern"
SERVICES = ["logs"]

_RECORDS = [{"id": "low", "n": 3}, {"id": "mid", "n": 8}, {"id": "high", "n": 12}]

#: a numeric comparison missing exactly one of its three parts
_BROKEN = {
    "no number": "{ $.n > }",
    "no operator": "{ $.n 5 }",
    "no selector": "{ > 5 }",
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's ``not_found`` codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises, naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _ids(logs, group: str, stream: str, pattern: str) -> list[str]:
    """The ``id`` of every event the pattern selects in the stream, following nextToken."""
    found: list[str] = []
    token = None
    while True:
        args = {"logGroupName": group, "logStreamNames": [stream], "filterPattern": pattern}
        if token:
            args["nextToken"] = token
        page = logs.filter_log_events(**args)
        found.extend(json.loads(e["message"])["id"] for e in page["events"])
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A numeric filter pattern needs a property selector, an operator and a number:
    dropping any one is refused with InvalidParameterException, while the whole one selects by value.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-numpat-")
    stream = "numeric-stream"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    now = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": now + i, "message": json.dumps(r)} for i, r in enumerate(_RECORDS)],
    )

    # Written events become searchable shortly after PutLogEvents returns.
    every = [r["id"] for r in _RECORDS]
    deadline = time.monotonic() + max(5.0, min(180.0, (ctx.time_left() or 900.0) - 60))
    while True:
        seen = _ids(logs, group, stream, "")
        if sorted(seen) == sorted(every) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert sorted(seen) == sorted(every), f"the written events never all became searchable: {seen!r}"

    whole = _ids(logs, group, stream, "{ $.n > 5 }")
    assert whole == ["mid", "high"], f"the complete numeric pattern selected {whole!r}, expected mid, high"

    outcomes = {
        part: _refusal(lambda p=pattern: logs.filter_log_events(
            logGroupName=group, logStreamNames=[stream], filterPattern=p))
        for part, pattern in _BROKEN.items()
    }
    expected = {part: ("InvalidParameterException", "Invalid filter pattern") for part in _BROKEN}
    assert outcomes == expected, f"patterns missing one part answered {outcomes!r}, expected {expected!r}"

    again = _ids(logs, group, stream, "{ $.n > 5 }")
    assert again == ["mid", "high"], f"after the refusals the complete pattern selected {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
