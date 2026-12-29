"""filter-log-events-selector-on-object-or-array-matches-nothing."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-log-events-selector-on-object-or-array-matches-nothing"
GROUP = "filter-pattern"
SERVICES = ["logs"]

#: ``nested`` holds an object and an array under the selected keys; ``flat`` holds scalars there
_RECORDS = [
    {"id": "nested", "box": {"size": 7}, "list": [7, 9]},
    {"id": "flat", "box": 7, "list": 7},
]

#: (filterPattern, the ids it selects)
_CASES = [
    ("{ $.box = 7 }", ["flat"]),
    ("{ $.box > 0 }", ["flat"]),
    ("{ $.box = * }", ["flat"]),
    ("{ $.list = 7 }", ["flat"]),
    ("{ $.list >= 7 }", ["flat"]),
    ("{ $.box.size = 7 }", ["nested"]),
    ("{ $.list[1] > 8 }", ["nested"]),
]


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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A JSON property selector that lands on an object or an array matches no event under =, > or a
    wildcard, while the same selector on a scalar and a path down to a leaf value both match.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-selnode-")
    stream = "node-stream"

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
    every = sorted(r["id"] for r in _RECORDS)
    deadline = time.monotonic() + max(5.0, min(180.0, (ctx.time_left() or 900.0) - 60))
    while True:
        seen = _ids(logs, group, stream, "")
        if sorted(seen) == every or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert sorted(seen) == every, f"the written events never all became searchable: {seen!r}"

    got = {pattern: _ids(logs, group, stream, pattern) for pattern, _ in _CASES}
    expected = dict(_CASES)
    wrong = {p: {"expected": expected[p], "got": got[p]} for p in expected if got[p] != expected[p]}
    assert not wrong, f"FilterLogEvents selected the wrong events: {wrong!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
