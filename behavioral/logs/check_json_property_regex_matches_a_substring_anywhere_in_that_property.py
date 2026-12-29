"""json-property-regex-matches-a-substring-anywhere-in-that-property."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "json-property-regex-matches-a-substring-anywhere-in-that-property"
GROUP = "filter-patterns"
SERVICES = ["logs"]

# (label, message): JSON records keyed by "id", plus one line that is not JSON.
_RECORDS = [
    ("r-prefix", json.dumps({"id": "r-prefix", "eventType": "TrailCreated"})),
    ("r-infix", json.dumps({"id": "r-infix", "eventType": "CloudTrailInsight"})),
    ("r-suffix", json.dumps({"id": "r-suffix", "eventType": "StopTrail"})),
    ("r-lower", json.dumps({"id": "r-lower", "eventType": "trailhead"})),
    ("r-upper", json.dumps({"id": "r-upper", "eventType": "TRAILS"})),
    ("r-elsewhere", json.dumps({"id": "r-elsewhere", "eventType": "AwsApiCall", "source": "Trail"})),
    ("r-text", "r-text unstructured line naming a Trail"),
]


def _gone_ok(undo, *missing: str):
    """Cleanup that calls ``undo`` and raises on any error but the ``missing`` codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in missing:
                raise

    return go


def _label(message: str) -> str:
    return json.loads(message)["id"] if message.startswith("{") else message.split(" ", 1)[0]


def _labels(logs, group: str, span, pattern: str | None = None) -> set[str]:
    """Labels of every event the filter returns over ``span``, following every page."""
    args = {"logGroupName": group, "startTime": span[0], "endTime": span[1]}
    if pattern is not None:
        args["filterPattern"] = pattern
    found: set[str] = set()
    for page in logs.get_paginator("filter_log_events").paginate(**args):
        found |= {_label(e["message"]) for e in page["events"]}
    return found


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An unanchored `%regex%` on a JSON property matches the term at the start, middle or end of that
    property's value, case-sensitively, and never through another property or a non-JSON line.
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/FilterAndPatternSyntax.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lgrxin-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda g=group: logs.delete_log_group(logGroupName=g),
                            "ResourceNotFoundException"))
    stream = "events"
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    start = int(time.time() * 1000) - 120_000
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": start + i * 1000, "message": m} for i, (_, m) in enumerate(_RECORDS)],
    )
    span = (start - 1000, start + len(_RECORDS) * 1000 + 1000)
    every = {label for label, _ in _RECORDS}

    left = ctx.time_left()
    wait_s = 120.0 if left is None else max(10.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + wait_s
    seen = _labels(logs, group, span)
    while seen != every:
        assert time.monotonic() < deadline, f"after {wait_s:.0f}s FilterLogEvents returned {sorted(seen)!r}"
        time.sleep(2)
        seen = _labels(logs, group, span)

    in_type = _labels(logs, group, span, "{ $.eventType = %Trail% }")
    assert in_type == {"r-prefix", "r-infix", "r-suffix"}, (
        f"{{ $.eventType = %Trail% }} selected {sorted(in_type)!r}; expected the three eventType values "
        "holding 'Trail' at the start, middle and end, not the lower/upper-case ones or another field"
    )

    in_source = _labels(logs, group, span, "{ $.source = %Trail% }")
    assert in_source == {"r-elsewhere"}, f"{{ $.source = %Trail% }} selected {sorted(in_source)!r}"

    bare = _labels(logs, group, span, "%Trail%")
    assert bare == {"r-prefix", "r-infix", "r-suffix", "r-elsewhere", "r-text"}, (
        f"the standalone %Trail% selected {sorted(bare)!r}; it matches the whole raw event, so every "
        "event spelling 'Trail' with that case, JSON or not, is expected"
    )

    folded = _labels(logs, group, span, "{ $.eventType = %[Tt][Rr][Aa][Ii][Ll]% }")
    assert folded == {"r-prefix", "r-infix", "r-suffix", "r-lower", "r-upper"}, (
        f"a character-class regex covering both cases selected {sorted(folded)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
