"""static-ip-allocate-and-release-are-audited-around-a-read-only-get."""

from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "static-ip-allocate-and-release-are-audited-around-a-read-only-get"
GROUP = "observability"
SERVICES = ["cloudtrail", "lightsail"]

# CloudTrail documents event history delivery as about 5 minutes on average, not as a bound.
_TRAIL_DELIVERY_BUDGET_S = 900.0
_PAUSE_S = 2.0
_SOURCE = "lightsail.amazonaws.com"
_EXPECTED = {"AllocateStaticIp": False, "GetStaticIp": True, "ReleaseStaticIp": False}
# CloudTrail stamps eventTime to the second; a longer gap between calls keeps their order visible.
_STEP_GAP_S = 1.5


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


def _trail_for(ct, since, name: str) -> dict[str, list[dict]]:
    """Lightsail records since ``since`` whose request names the static IP, by event name."""
    out: dict[str, list[dict]] = {}
    try:
        pages = ct.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventSource", "AttributeValue": _SOURCE}],
            StartTime=since,
        )
        for page in pages:
            for event in page["Events"]:
                record = json.loads(event["CloudTrailEvent"])
                if (record.get("requestParameters") or {}).get("staticIpName") == name:
                    out.setdefault(record["eventName"], []).append(record)
    except ClientError as exc:
        # LookupEvents allows two calls a second per account; a throttled read saw nothing new.
        if exc.response["Error"]["Code"] != "ThrottlingException":
            raise
    return out


@tags("axis:happy-path", "concern:eventing", "plane:control")
def run(ctx) -> None:
    """Allocating and releasing a static IP are audited as write events and reading it between
    them as a read-only one, each naming the IP, in the caller's region and account, in call order.
    """
    ls, ct = ctx.client("lightsail"), ctx.client("cloudtrail")
    name = ctx.unique_name("sim2real-ct-sip-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    ls.allocate_static_ip(staticIpName=name)
    ctx.on_cleanup(lambda: _release(ls, name))
    time.sleep(_STEP_GAP_S)
    held = ls.get_static_ip(staticIpName=name)["staticIp"]
    assert (held["name"], held["isAttached"]) == (name, False), (
        f"the new static IP read as (name matches, attached) {(held['name'] == name, held['isAttached'])!r}"
    )
    time.sleep(_STEP_GAP_S)
    ls.release_static_ip(staticIpName=name)
    names = {s["name"] for p in ls.get_paginator("get_static_ips").paginate() for s in p["staticIps"]}
    assert name not in names, "the released static IP is still listed"

    deadline = time.monotonic() + _TRAIL_DELIVERY_BUDGET_S
    seen = _trail_for(ct, since, name)
    while not set(_EXPECTED) <= set(seen):
        assert time.monotonic() < deadline, (
            f"after {_TRAIL_DELIVERY_BUDGET_S:.0f} s CloudTrail held only {sorted(seen)} "
            f"of {sorted(_EXPECTED)} for the static IP"
        )
        time.sleep(_PAUSE_S)
        seen = _trail_for(ct, since, name)

    for event, read_only in _EXPECTED.items():
        assert len(seen[event]) == 1, f"{event} was audited {len(seen[event])} times, expected once"
        record = seen[event][0]
        facts = (record["eventSource"], record["eventType"], record["readOnly"],
                 record["awsRegion"], record.get("errorCode"))
        assert facts == (_SOURCE, "AwsApiCall", read_only, ctx.region, None), (
            f"{event} audited as (source, type, readOnly, region, errorCode) {facts!r}"
        )
        assert record["recipientAccountId"] == ctx.account, (
            f"{event} was audited in another account"
        )
    stamps = [_stamp(seen[event][0]) for event in _EXPECTED]
    assert stamps[0] < stamps[1] < stamps[2], (
        f"the eventTimes of {list(_EXPECTED)} are not in call order: "
        f"{[t.isoformat() for t in stamps]}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
