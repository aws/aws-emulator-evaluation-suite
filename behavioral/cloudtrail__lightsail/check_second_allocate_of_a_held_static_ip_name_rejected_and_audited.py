"""second-allocate-of-a-held-static-ip-name-rejected-and-audited."""

from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "second-allocate-of-a-held-static-ip-name-rejected-and-audited"
GROUP = "observability"
SERVICES = ["cloudtrail", "lightsail"]

# CloudTrail documents event history delivery as about 5 minutes on average, not as a bound.
_TRAIL_DELIVERY_BUDGET_S = 900.0
_PAUSE_S = 2.0
_SOURCE = "lightsail.amazonaws.com"
# CloudTrail stamps eventTime to the second; a longer gap between allocations keeps their order visible.
_STEP_GAP_S = 1.5


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _release(ls, name: str) -> None:
    """Release the static IP; one already released is gone, not a failure."""
    try:
        ls.release_static_ip(staticIpName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _stamp(record: dict) -> datetime.datetime:
    """The record's eventTime as an aware datetime."""
    return datetime.datetime.fromisoformat(record["eventTime"].replace("Z", "+00:00"))


def _allocations(ct, since, name: str) -> list[dict]:
    """CloudTrail's AllocateStaticIp records since ``since`` that name the static IP."""
    try:
        pages = ct.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "AllocateStaticIp"}],
            StartTime=since,
        )
        records = [json.loads(e["CloudTrailEvent"]) for p in pages for e in p["Events"]]
    except ClientError as exc:
        # LookupEvents allows two calls a second per account; a throttled read saw nothing new.
        if exc.response["Error"]["Code"] != "ThrottlingException":
            raise
        return []
    return [r for r in records
            if r["eventSource"] == _SOURCE
            and (r.get("requestParameters") or {}).get("staticIpName") == name]


@tags("axis:rejection", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second AllocateStaticIp of a name already held is refused without moving the held
    address, and CloudTrail audits that attempt with its code after the first one's success.
    """
    ls, ct = ctx.client("lightsail"), ctx.client("cloudtrail")
    name = ctx.unique_name("sim2real-ct-dup-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    ls.allocate_static_ip(staticIpName=name)
    ctx.on_cleanup(lambda: _release(ls, name))
    address = ls.get_static_ip(staticIpName=name)["staticIp"]["ipAddress"]
    time.sleep(_STEP_GAP_S)

    got = _refusal(lambda: ls.allocate_static_ip(staticIpName=name))
    assert got == ("InvalidInputException", f"Some names are already in use: {name}"), (
        f"allocating a held name again answered {got!r}"
    )
    held = [s for p in ls.get_paginator("get_static_ips").paginate()
            for s in p["staticIps"] if s["name"] == name]
    assert [s["ipAddress"] for s in held] == [address], (
        f"after the refusal {len(held)} static IP(s) carry the name, the address "
        f"{'kept' if held and held[0]['ipAddress'] == address else 'changed'}"
    )

    # Once the name is free again the identical call succeeds.
    ls.release_static_ip(staticIpName=name)
    time.sleep(_STEP_GAP_S)
    ls.allocate_static_ip(staticIpName=name)
    again = ls.get_static_ip(staticIpName=name)["staticIp"]
    assert again["name"] == name, "the reallocated static IP reads under another name"

    deadline = time.monotonic() + _TRAIL_DELIVERY_BUDGET_S
    calls = _allocations(ct, since, name)
    while len(calls) < 3:
        assert time.monotonic() < deadline, (
            f"after {_TRAIL_DELIVERY_BUDGET_S:.0f} s CloudTrail held {len(calls)} of the 3 "
            f"AllocateStaticIp calls naming the static IP"
        )
        time.sleep(_PAUSE_S)
        calls = _allocations(ct, since, name)

    assert len(calls) == 3, f"CloudTrail held {len(calls)} AllocateStaticIp calls, expected 3"
    calls.sort(key=_stamp)
    stamps = [_stamp(r) for r in calls]
    assert stamps[0] < stamps[1] < stamps[2], (
        f"two allocations share an eventTime: {[t.isoformat() for t in stamps]}"
    )
    outcomes = [(r.get("errorCode") or "", r.get("errorMessage") or "") for r in calls]
    assert outcomes == [("", ""), got, ("", "")], (
        f"the allocations in eventTime order were audited with (errorCode, errorMessage) {outcomes!r}"
    )
    assert all(r["readOnly"] is False for r in calls), "an allocation was audited as read-only"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
