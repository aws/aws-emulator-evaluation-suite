"""list-runtimes-shows-created-then-pending-deletion."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-runtimes-shows-created-then-pending-deletion"
GROUP = "runtimes"
SERVICES = ["lambda-core"]

# The deletion instant is a week out; this absorbs host and service clock skew.
_CLOCK_SLACK = timedelta(minutes=10)


def _schedule_runtime_deletion(core, name: str) -> None:
    """Schedule deletion of runtime ``name`` unless it is already gone or scheduled."""
    try:
        state = core.get_runtime(RuntimeName=name).get("State")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if state in ("PENDING_DELETION", "DELETING"):
        return
    try:
        core.delete_runtime(RuntimeName=name, RecoveryWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _utc(stamp) -> datetime:
    """A ``YYYY-MM-DDTHH:MM:SS[.fff...]Z`` string as an aware UTC datetime."""
    assert isinstance(stamp, str) and stamp.endswith("Z"), f"{stamp!r} is not a UTC instant"
    seconds, _, digits = stamp[:-1].partition(".")
    parsed = datetime.strptime(seconds, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    return parsed + timedelta(microseconds=int(digits.ljust(6, "0")[:6]) if digits else 0)


def _listed(core, names: set[str]) -> dict[str, list[dict]]:
    """Every ListRuntimes entry whose Name is in ``names``, across all pages, keyed by name."""
    found: dict[str, list[dict]] = {n: [] for n in names}
    kwargs: dict = {"MaxResults": 50}
    for _ in range(40):
        page = core.list_runtimes(**kwargs)
        for item in page["Items"]:
            if item.get("Name") in found:
                found[item["Name"]].append(item)
        token = page.get("NextToken")
        if not token:
            return found
        kwargs["NextToken"] = token
    raise AssertionError("ListRuntimes still returned a NextToken after 40 pages")


def _await_listing(ctx, core, names: set[str], want_state: dict[str, str]) -> dict[str, dict]:
    """The single listed entry per name once each shows its wanted State, within the time left."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(30.0, min(120.0, (left or 120.0) - 30.0))
    while True:
        found = _listed(core, names)
        for n, items in found.items():
            assert len(items) <= 1, f"ListRuntimes listed runtime {n!r} {len(items)} times"
        states = {n: (items[0].get("State") if items else None) for n, items in found.items()}
        if states == want_state:
            return {n: items[0] for n, items in found.items()}
        if time.monotonic() > deadline:
            raise AssertionError(f"ListRuntimes showed States {states!r}, expected {want_state!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListRuntimes lists each created runtime once with its GetRuntime fields; after one is
    deleted it still lists, PENDING_DELETION with a PendingDeletionAt, beside its ACTIVE sibling.
    """
    core = ctx.client("lambda-core")
    kept = ctx.unique_name("sim2real-behav-rtlist-")
    dropped = ctx.unique_name("sim2real-behav-rtlist-")
    for n in (kept, dropped):
        core.create_runtime(Name=n, Description=f"listed runtime {n}", Tags={"sim2real": CHECK})
        ctx.on_cleanup(lambda n=n: _schedule_runtime_deletion(core, n))

    names = {kept, dropped}
    listed = _await_listing(ctx, core, names, {kept: "ACTIVE", dropped: "ACTIVE"})
    for n in names:
        got = core.get_runtime(RuntimeName=n)
        fields = ("Arn", "Name", "Description", "State", "LastModified")
        entry = {k: listed[n].get(k) for k in fields}
        read = {k: got.get(k) for k in fields}
        assert entry == read, f"ListRuntimes entry {entry!r} differs from GetRuntime {read!r}"
        assert "PendingDeletionAt" not in listed[n], (
            f"ACTIVE runtime listed with PendingDeletionAt {listed[n].get('PendingDeletionAt')!r}"
        )

    sent = datetime.now(timezone.utc)
    core.delete_runtime(RuntimeName=dropped, RecoveryWindowInDays=7)
    answered = datetime.now(timezone.utc)

    after = _await_listing(ctx, core, names, {kept: "ACTIVE", dropped: "PENDING_DELETION"})
    listed_due = _utc(after[dropped].get("PendingDeletionAt"))
    read_due = _utc(core.get_runtime(RuntimeName=dropped).get("PendingDeletionAt"))
    assert listed_due == read_due, (
        f"listed PendingDeletionAt {listed_due.isoformat()} differs from GetRuntime's "
        f"{read_due.isoformat()}"
    )
    earliest = sent + timedelta(days=7) - _CLOCK_SLACK
    latest = answered + timedelta(days=7) + _CLOCK_SLACK
    assert earliest <= listed_due <= latest, (
        f"a 7-day window listed PendingDeletionAt {listed_due.isoformat()}, outside "
        f"{earliest.isoformat()} .. {latest.isoformat()}"
    )
    assert after[dropped].get("Arn") == listed[dropped]["Arn"], (
        f"the deleted runtime's listed Arn changed to {after[dropped].get('Arn')!r}"
    )
    assert "PendingDeletionAt" not in after[kept], (
        f"the untouched runtime listed with PendingDeletionAt {after[kept]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
