"""filter-log-events-hundred-and-one-stream-names-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-log-events-hundred-and-one-stream-names-rejected"
GROUP = "filter-stream-scope"
SERVICES = ["logs"]

#: InputLogStreamNames holds at most 100 names.
_MAX_NAMES = 100


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises as well."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _filtered(logs, group: str, names: list[str]) -> list[tuple[str, int, str]]:
    """(stream, timestamp, message) of every event FilterLogEvents returns for ``names``."""
    rows = []
    for page in logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, logStreamNames=names):
        rows.extend((e["logStreamName"], e["timestamp"], e["message"]) for e in page["events"])
    return rows


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """FilterLogEvents scoped to named streams returns exactly their events; a 100-name list naming
    unknown streams is refused as not found, and a 101-name list fails its length check first.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-fle-scope-")

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))

    base = int(time.time() * 1000) - 120_000
    written = {
        "named-a": [(base + 0, "a first"), (base + 3_000, "a second")],
        "named-b": [(base + 1_000, "b only")],
        "unnamed": [(base + 2_000, "outside the list")],
    }
    for stream, events in written.items():
        logs.create_log_stream(logGroupName=group, logStreamName=stream)
        logs.put_log_events(logGroupName=group, logStreamName=stream,
                            logEvents=[{"timestamp": t, "message": m} for t, m in events])

    want = sorted(((s, t, m) for s in ("named-a", "named-b") for t, m in written[s]),
                  key=lambda row: row[1])
    got: list = []
    for _ in range(20):
        got = _filtered(logs, group, ["named-a", "named-b"])
        if len(got) >= len(want):
            break
        time.sleep(2)
    assert got == want, f"the two named streams returned {got!r}, expected {want!r}"

    # At the limit the list is checked for existence: a name no stream carries is refused.
    at_limit = ["named-a", "named-b"] + [f"ghost-{i:03d}" for i in range(_MAX_NAMES - 2)]
    missing = _refusal(lambda: logs.filter_log_events(logGroupName=group, logStreamNames=at_limit))
    assert missing == ("ResourceNotFoundException", "The specified log stream does not exist."), (
        f"{_MAX_NAMES} names with unknown streams answered {missing!r}"
    )

    # One past the limit the length is refused first, before any name is looked up.
    too_many = at_limit + ["ghost-extra"]
    code, message = _refusal(
        lambda: logs.filter_log_events(logGroupName=group, logStreamNames=too_many)
    )
    expected = (
        "1 validation error detected: Value at 'logStreamNames' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_MAX_NAMES}"
    )
    assert (code, message) == ("InvalidParameterException", expected), (
        f"{_MAX_NAMES + 1} stream names answered {code!r} {message!r}"
    )

    everything = []
    for page in logs.get_paginator("filter_log_events").paginate(logGroupName=group):
        everything.extend(e["logStreamName"] for e in page["events"])
    assert sorted(everything) == ["named-a", "named-a", "named-b", "unnamed"], (
        f"an unscoped filter must still see all four events: {everything!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
