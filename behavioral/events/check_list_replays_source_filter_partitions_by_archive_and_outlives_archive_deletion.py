"""list-replays-source-filter-partitions-by-archive-and-outlives-archive-deletion."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-replays-source-filter-partitions-by-archive-and-outlives-archive-deletion"
GROUP = "replay"
SERVICES = ["events"]

_SETTLE_S = 90.0
_LIVE = ("STARTING", "RUNNING")


def _wait_for(read, done, cap_s: float, what: str, ctx):
    """Poll ``read`` until ``done`` holds; raise naming the last value on timeout."""
    left = ctx.time_left()
    cap_s = cap_s if left is None else max(5.0, min(cap_s, left - 10.0))
    deadline = time.monotonic() + cap_s
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up after {cap_s:.0f}s waiting for {what}; last read {last!r}")
        time.sleep(2)


def _replays_of(events, archive_arn: str) -> dict:
    """Every replay ListReplays reports for one archive, as name -> EventSourceArn."""
    found, token = {}, None
    while True:
        page = events.list_replays(EventSourceArn=archive_arn, **({"NextToken": token} if token else {}))
        found.update({r["ReplayName"]: r.get("EventSourceArn") for r in page["Replays"]})
        token = page.get("NextToken")
        if not token:
            return found


def _archive_absent(events, name: str) -> bool:
    try:
        events.describe_archive(ArchiveName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _drop_archive(events, name: str) -> None:
    try:
        events.delete_archive(ArchiveName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _stop_replay(events, name: str) -> None:
    """Teardown: a replay still in flight is cancelled so it ends with the check."""
    if events.describe_replay(ReplayName=name)["State"] in _LIVE:
        try:
            events.cancel_replay(ReplayName=name)
        except ClientError as exc:
            # A replay can finish between the read and the cancel; accept that only once a read
            # shows it is no longer in flight.
            if exc.response["Error"]["Code"] != "IllegalStatusException":
                raise
            if events.describe_replay(ReplayName=name)["State"] in _LIVE:
                raise


def _delete_bus(events, name: str) -> None:
    """Delete the bus once its archives' managed rules are gone; any other refusal raises."""
    for attempt in range(8):
        try:
            events.delete_event_bus(Name=name)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            # An archive's managed rule leaves the bus shortly after DeleteArchive returns.
            held = (err["Code"] == "ValidationException"
                    and err["Message"] == "EventBus can't be deleted since it has rules.")
            if not held or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 16))


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListReplays filtered by EventSourceArn lists only the replays started from that archive,
    and a replay stays listed under its archive's ARN after the archive itself is deleted."""
    events = ctx.client("events")
    bus = ctx.unique_name("sim2real-lrsrc-bus-")
    bus_arn = events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])["EventBusArn"]
    ctx.on_cleanup(lambda: _delete_bus(events, bus))
    prefix = rf"arn:[^:]+:events:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
    assert re.fullmatch(prefix + rf"event-bus/{re.escape(bus)}", bus_arn), f"event bus ARN has an unexpected form: {bus_arn!r}"

    first = ctx.unique_name("sim2real-lrsrc-one-")
    first_arn = events.create_archive(ArchiveName=first, EventSourceArn=bus_arn)["ArchiveArn"]
    ctx.on_cleanup(lambda: _drop_archive(events, first))
    second = ctx.unique_name("sim2real-lrsrc-two-")
    second_arn = events.create_archive(ArchiveName=second, EventSourceArn=bus_arn)["ArchiveArn"]
    ctx.on_cleanup(lambda: _drop_archive(events, second))
    for name, arn in ((first, first_arn), (second, second_arn)):
        assert re.fullmatch(prefix + rf"archive/{re.escape(name)}", arn), f"archive ARN has an unexpected form: {arn!r}"
    assert first_arn != second_arn, f"two archives must have distinct ARNs, both are {first_arn!r}"
    for name in (first, second):
        state = _wait_for(lambda n=name: events.describe_archive(ArchiveName=n)["State"],
                          lambda s: s in ("ENABLED", "CREATE_FAILED"), _SETTLE_S, f"archive {name} to settle", ctx)
        assert state == "ENABLED", f"archive {name} settled {state!r}, expected ENABLED"

    now = datetime.datetime.now(datetime.timezone.utc)
    window = {"EventStartTime": now - datetime.timedelta(minutes=40),
              "EventEndTime": now - datetime.timedelta(minutes=30)}
    from_first = ctx.unique_name("sim2real-lrsrc-rp1-")
    events.start_replay(ReplayName=from_first, EventSourceArn=first_arn, Destination={"Arn": bus_arn}, **window)
    ctx.on_cleanup(lambda: _stop_replay(events, from_first))
    from_second = ctx.unique_name("sim2real-lrsrc-rp2-")
    events.start_replay(ReplayName=from_second, EventSourceArn=second_arn, Destination={"Arn": bus_arn}, **window)
    ctx.on_cleanup(lambda: _stop_replay(events, from_second))
    ours = {from_first, from_second}

    listed_first = _wait_for(lambda: _replays_of(events, first_arn), lambda m: from_first in m,
                             _SETTLE_S, "the first archive's replay to list", ctx)
    assert set(listed_first) & ours == {from_first}, (
        f"filtering on the first archive must list only its own replay of ours, got {sorted(set(listed_first) & ours)!r}"
    )
    stray = {n: arn for n, arn in listed_first.items() if arn != first_arn}
    assert not stray, f"entries listed under the first archive carry another EventSourceArn: {stray!r}"

    listed_second = _wait_for(lambda: _replays_of(events, second_arn), lambda m: from_second in m,
                              _SETTLE_S, "the second archive's replay to list", ctx)
    assert set(listed_second) & ours == {from_second}, (
        f"filtering on the second archive must list only its own replay of ours, got {sorted(set(listed_second) & ours)!r}"
    )

    _stop_replay(events, from_second)
    events.delete_archive(ArchiveName=second)
    _wait_for(lambda: _archive_absent(events, second), bool, _SETTLE_S, "the deleted archive to read absent", ctx)

    after = _wait_for(lambda: _replays_of(events, second_arn), lambda m: from_second in m,
                      _SETTLE_S, "the deleted archive's replay to stay listed", ctx)
    assert after[from_second] == second_arn, (
        f"the replay must keep its archive's ARN as EventSourceArn, got {after[from_second]!r}"
    )
    described = events.describe_replay(ReplayName=from_second)
    assert described["EventSourceArn"] == second_arn, (
        f"DescribeReplay must still name the deleted archive, got {described['EventSourceArn']!r}"
    )
    remaining = _replays_of(events, first_arn)
    assert set(remaining) & ours == {from_first}, (
        f"deleting the second archive must not move replays under the first, got {sorted(set(remaining) & ours)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
