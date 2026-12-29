"""filter-pattern-bracket-selector-reads-a-key-holding-a-period."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-pattern-bracket-selector-reads-a-key-holding-a-period"
GROUP = "filter-pattern"
SERVICES = ["logs"]

_RECORDS = {
    "dotted-key": {"cluster.name": "c", "label": "dotted-key"},
    "nested-object": {"cluster": {"name": "c"}, "label": "nested-object"},
    "dotted-other-value": {"cluster.name": "d", "label": "dotted-other-value"},
}


def _teardown(undo, *not_found: str):
    """A cleanup that raises on any failure except the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _labels(logs, group: str, pattern: str, deadline: float) -> list[str]:
    """Every label FilterLogEvents returns for ``pattern``, following nextToken to the end."""
    found: list[str] = []
    kwargs = {"logGroupName": group, "filterPattern": pattern}
    while True:
        page = logs.filter_log_events(**kwargs)
        found.extend(json.loads(e["message"])["label"] for e in page["events"])
        token = page.get("nextToken")
        if not token:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"pattern {pattern!r} still paging at the deadline")
        kwargs["nextToken"] = token


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A JSON filter `$.['cluster.name']` selects the top-level key whose name holds a period, not the
    nested path `cluster` -> `name`, and compares the value of that key alone.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/FilterAndPatternSyntax.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-dotkey-")
    stream = "events"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    base = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group, logStreamName=stream,
        logEvents=[{"timestamp": base + i, "message": json.dumps(body)}
                   for i, body in enumerate(_RECORDS.values())],
    )

    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(20.0, min(120.0, left - 60.0))
    while True:
        everything = _labels(logs, group, "", deadline)
        if set(everything) == set(_RECORDS):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"only {sorted(set(everything))!r} of the 3 events became searchable")
        time.sleep(2)

    bracket = _labels(logs, group, "{ $.['cluster.name'] = \"c\" }", deadline)
    assert bracket == ["dotted-key"], (
        f"$.['cluster.name'] = \"c\" matched {bracket!r}; expected only the event whose top-level key "
        "is 'cluster.name' with value c"
    )

    bracket_other = _labels(logs, group, "{ $.['cluster.name'] = \"d\" }", deadline)
    assert bracket_other == ["dotted-other-value"], (
        f"$.['cluster.name'] = \"d\" matched {bracket_other!r}; expected only the event holding d"
    )

    nested = _labels(logs, group, "{ $.cluster.name = \"c\" }", deadline)
    assert nested == ["nested-object"], (
        f"the nested selector $.cluster.name = \"c\" matched {nested!r}; expected only the event "
        "whose object cluster holds name c"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
