"""list-replays-source-filter-naming-an-event-bus-rejected."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-replays-source-filter-naming-an-event-bus-rejected"
GROUP = "replay"
SERVICES = ["events"]

_SETTLE_S = 90.0
_LIVE = ("STARTING", "RUNNING")
_NOT_AN_ARCHIVE = "Parameter EventSourceArn is not valid. Reason: Must contain an archive ARN."


def _refusal(call):
    """(code, message) of a call expected to be refused; a success raises with what it returned."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _names_under(events, source_arn: str) -> set:
    names, token = set(), None
    while True:
        page = events.list_replays(EventSourceArn=source_arn, **({"NextToken": token} if token else {}))
        names.update(r["ReplayName"] for r in page["Replays"])
        token = page.get("NextToken")
        if not token:
            return names


def _until(read, done, cap_s: float, what: str, ctx):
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


def _end_replay(events, name: str) -> None:
    """Teardown: cancel the replay if it is still in flight."""
    if events.describe_replay(ReplayName=name)["State"] in _LIVE:
        try:
            events.cancel_replay(ReplayName=name)
        except ClientError as exc:
            # It may have finished since the read; only a read showing it ended accepts that.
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


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListReplays refuses an event bus ARN as its EventSourceArn filter, though the bus has a
    replayed archive; that archive's ARN lists the replay and an unknown archive's ARN lists none."""
    events = ctx.client("events")
    bus = ctx.unique_name("sim2real-lrbus-bus-")
    bus_arn = events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])["EventBusArn"]
    ctx.on_cleanup(lambda: _delete_bus(events, bus))
    prefix = rf"arn:[^:]+:events:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
    assert re.fullmatch(prefix + rf"event-bus/{re.escape(bus)}", bus_arn), f"event bus ARN has an unexpected form: {bus_arn!r}"
    archive = ctx.unique_name("sim2real-lrbus-arc-")
    archive_arn = events.create_archive(ArchiveName=archive, EventSourceArn=bus_arn)["ArchiveArn"]
    ctx.on_cleanup(lambda: events.delete_archive(ArchiveName=archive))
    assert re.fullmatch(prefix + rf"archive/{re.escape(archive)}", archive_arn), (
        f"archive ARN has an unexpected form: {archive_arn!r}"
    )
    state = _until(lambda: events.describe_archive(ArchiveName=archive)["State"],
                   lambda s: s in ("ENABLED", "CREATE_FAILED"), _SETTLE_S, "the archive to settle", ctx)
    assert state == "ENABLED", f"the archive settled {state!r}, expected ENABLED"

    now = datetime.datetime.now(datetime.timezone.utc)
    replay = ctx.unique_name("sim2real-lrbus-rp-")
    events.start_replay(ReplayName=replay, EventSourceArn=archive_arn, Destination={"Arn": bus_arn},
                        EventStartTime=now - datetime.timedelta(minutes=50),
                        EventEndTime=now - datetime.timedelta(minutes=45))
    ctx.on_cleanup(lambda: _end_replay(events, replay))

    listed = _until(lambda: _names_under(events, archive_arn), lambda n: replay in n, _SETTLE_S,
                    "the replay to list under its archive", ctx)
    assert replay in listed, f"the archive's own ARN must list its replay, got {sorted(listed)!r}"

    got = _refusal(lambda: events.list_replays(EventSourceArn=bus_arn))
    assert got == ("ValidationException", _NOT_AN_ARCHIVE), (
        f"an event bus ARN as the EventSourceArn filter must be refused as not an archive, got {got!r}"
    )

    unknown_arn = archive_arn[: -len(archive)] + ctx.unique_name("sim2real-lrbus-none-")
    unknown = _names_under(events, unknown_arn)
    assert unknown == set(), f"an archive ARN nothing was created under must list no replays, got {sorted(unknown)!r}"

    again = _names_under(events, archive_arn)
    assert replay in again, f"the refused filter must leave the archive's listing intact, got {sorted(again)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
