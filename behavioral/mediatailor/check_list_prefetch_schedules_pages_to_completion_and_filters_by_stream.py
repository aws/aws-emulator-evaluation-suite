"""list-prefetch-schedules-pages-to-completion-and-filters-by-stream."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-prefetch-schedules-pages-to-completion-and-filters-by-stream"
GROUP = "prefetch-schedule"
SERVICES = ["mediatailor"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _gone(ctx, fn):
    """(code, message) ``fn`` raises once a delete has reached it, polled within a bounded wait."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60)))
    while True:
        try:
            answer = fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        if time.monotonic() > deadline:
            raise AssertionError(f"still readable after its delete: {answer!r}")
        time.sleep(2)


def _drain(ctx, mt, config: str, **filters):
    """(names in page order, largest page) from one-item pages, followed until NextToken is gone.

    An empty page with a NextToken is not the end: the walk continues past it.
    """
    names, widest, token = [], 0, None
    while True:
        left = ctx.time_left()
        assert left is None or left > 30, f"listing still had a NextToken after {len(names)} items"
        kwargs = dict(PlaybackConfigurationName=config, MaxResults=1, **filters)
        if token:
            kwargs["NextToken"] = token
        page = mt.list_prefetch_schedules(**kwargs)
        items = page.get("Items", [])
        widest = max(widest, len(items))
        names.extend(item["Name"] for item in items)
        token = page.get("NextToken")
        if not token:
            return names, widest


def _settled(ctx, mt, config: str, want: set, **filters):
    """The drained listing once its names equal ``want``, or the last one read at the deadline."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60)))
    while True:
        names, widest = _drain(ctx, mt, config, **filters)
        if set(names) == want or time.monotonic() > deadline:
            return names, widest
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Following ListPrefetchSchedules NextToken at MaxResults 1 returns every schedule exactly once
    in pages of at most one, StreamId and ScheduleType filter the walk, and a deleted one drops out.
    """
    mt = ctx.client("mediatailor")
    config = ctx.unique_name("sim2real-mt-pfcfg-")
    mt.put_playback_configuration(
        Name=config, VideoContentSourceUrl="https://example.com/live",
        AdDecisionServerUrl="https://example.com/ads", Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda n=config: mt.delete_playback_configuration(Name=n),
                             "NotFoundException"))

    # Windows sit hours ahead, so nothing is retrieved while the schedules exist.
    now = datetime.now(timezone.utc).replace(microsecond=0)
    retrieval = {"StartTime": now + timedelta(hours=6), "EndTime": now + timedelta(hours=7)}
    consumption = {"StartTime": now + timedelta(hours=7), "EndTime": now + timedelta(hours=8)}
    streams = {"pf-a1": "stream-alpha", "pf-a2": "stream-alpha", "pf-b1": "stream-beta"}
    for sched, stream in streams.items():
        mt.create_prefetch_schedule(
            PlaybackConfigurationName=config, Name=sched, StreamId=stream,
            Retrieval=retrieval, Consumption=consumption, Tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(_teardown(
            lambda s=sched: mt.delete_prefetch_schedule(PlaybackConfigurationName=config, Name=s),
            # A schedule already gone answers a bodiless HTTP 404.
            "NotFoundException", "404"))

    every = set(streams)
    names, widest = _settled(ctx, mt, config, every)
    assert sorted(names) == sorted(every), f"the paged walk returned {names!r}, expected {sorted(every)!r}"
    assert widest <= 1, f"a MaxResults=1 page held {widest} items"

    alpha, _ = _settled(ctx, mt, config, {"pf-a1", "pf-a2"}, StreamId="stream-alpha")
    assert sorted(alpha) == ["pf-a1", "pf-a2"], f"StreamId stream-alpha listed {alpha!r}"

    single, _ = _settled(ctx, mt, config, every, ScheduleType="SINGLE")
    assert sorted(single) == sorted(every), f"ScheduleType SINGLE listed {single!r}"
    recurring, _ = _drain(ctx, mt, config, ScheduleType="RECURRING")
    assert recurring == [], f"ScheduleType RECURRING listed {recurring!r} with only single schedules"

    mt.delete_prefetch_schedule(PlaybackConfigurationName=config, Name="pf-a1")
    remaining = every - {"pf-a1"}
    after, _ = _settled(ctx, mt, config, remaining)
    assert sorted(after) == sorted(remaining), f"after deleting pf-a1 the walk returned {after!r}"
    code, message = _gone(
        ctx, lambda: mt.get_prefetch_schedule(PlaybackConfigurationName=config, Name="pf-a1"))
    assert code == "NotFoundException", f"reading the deleted schedule gave {code}: {message!r}"
    assert message == f"PrefetchSchedule pf-a1 for PlaybackConfiguration {config} not found", f"unexpected not-found message {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
