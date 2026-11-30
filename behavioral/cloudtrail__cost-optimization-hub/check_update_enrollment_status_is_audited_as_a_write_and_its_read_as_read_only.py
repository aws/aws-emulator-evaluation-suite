"""update-enrollment-status-is-audited-as-a-write-and-its-read-as-read-only."""

from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-enrollment-status-is-audited-as-a-write-and-its-read-as-read-only"
GROUP = "eventing"
SERVICES = ["cloudtrail", "cost-optimization-hub"]

# Cost Optimization Hub serves one endpoint, in us-east-1, and its events land in that Region's
# event history: a region-pinned service, not a literal choice.
_HUB_REGION = "us-east-1"
_SOURCE = "cost-optimization-hub.amazonaws.com"
# CloudTrail documents event history delivery as about 5 minutes on average, not as a bound.
_DELIVERY_BUDGET_S = 900.0
_POLL_S = 2.0
_MAX_PAGES = 20
_SLOWED = ("ThrottlingException", "Throttling")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_READS = 10


def _rid(response: dict) -> str:
    """The request id the service answered with, which CloudTrail stores as requestID."""
    rid = response["ResponseMetadata"]["RequestId"]
    assert _UUID.fullmatch(rid or ""), f"the request id is not a UUID ({len(rid or '')} chars)"
    return rid


def _enrollment(hub) -> str:
    """This account's own enrollment status; an account never enrolled lists no item."""
    items = hub.list_enrollment_statuses().get("items", [])
    return items[0]["status"] if items else "Inactive"


def _restore_enrollment(hub, status: str) -> None:
    hub.update_enrollment_status(status=status)


def _delivered(trail, wanted: dict[str, str], since: datetime.datetime) -> dict[str, dict]:
    """{request id: record} for the wanted ``{request id: event name}`` pairs delivered so far."""
    found: dict[str, dict] = {}
    for name in sorted(set(wanted.values())):
        kwargs = {
            "LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": name}],
            "StartTime": since,
        }
        for _ in range(_MAX_PAGES):
            try:
                page = trail.lookup_events(**kwargs)
            except ClientError as exc:
                if exc.response["Error"]["Code"] in _SLOWED:
                    break  # LookupEvents allows 2 calls a second; read again on the next round
                raise
            for event in page.get("Events", []):
                record = json.loads(event["CloudTrailEvent"])
                if wanted.get(record.get("requestID")) == name:
                    found[record["requestID"]] = record
            token = page.get("NextToken")
            if not token:
                break
            kwargs["NextToken"] = token
    return found


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:eventing",
    "concern:representation",
    "dp:api",
    "plane:control",
    "plane:data",
    "resource:account-singleton:cost-optimization-hub-enrollment",
)
def run(ctx) -> None:
    """An enrollment change is recorded as a management write naming the status sent and returned,
    and the enrollment read beside it as read-only: what an audit of opt-in changes relies on.

    Reference: https://docs.aws.amazon.com/cost-management/latest/userguide/logging-with-cloudtrail.html
    """
    hub = ctx.client("cost-optimization-hub", region=_HUB_REGION)
    trail = ctx.client("cloudtrail", region=_HUB_REGION)
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    prior = _enrollment(hub)
    ctx.on_cleanup(lambda status=prior: _restore_enrollment(hub, status))

    # Start enrolled, so the audited write below is a real Active -> Inactive transition.
    if prior != "Active":
        opted = hub.update_enrollment_status(status="Active")
        assert opted.get("status") == "Active", f"the opt-in answered {opted.get('status')!r}"

    write = hub.update_enrollment_status(status="Inactive")
    assert write.get("status") == "Inactive", f"UpdateEnrollmentStatus answered {write.get('status')!r}"
    write_id = _rid(write)

    # The opt-out may take a moment to be listed; the last read is the one audited.
    pause = 1.0
    for attempt in range(_READS):
        read = hub.list_enrollment_statuses()
        listed = [item.get("status") for item in read.get("items", [])]
        if listed[:1] == ["Inactive"] or attempt == _READS - 1:
            break
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    assert listed[:1] == ["Inactive"], f"ListEnrollmentStatuses listed {listed!r} after the opt-out"
    read_id = _rid(read)
    assert read_id != write_id, "the write and the read answered with one request id"

    wanted = {write_id: "UpdateEnrollmentStatus", read_id: "ListEnrollmentStatuses"}
    deadline = time.monotonic() + _DELIVERY_BUDGET_S
    records = _delivered(trail, wanted, since)
    while set(records) != set(wanted):
        missing = sorted(wanted[r] for r in wanted if r not in records)
        assert time.monotonic() < deadline, (
            f"CloudTrail delivered no event for {missing} within {_DELIVERY_BUDGET_S:.0f} s"
        )
        time.sleep(_POLL_S)
        records = _delivered(trail, wanted, since)

    for rid, name in wanted.items():
        rec = records[rid]
        assert rec.get("eventSource") == _SOURCE, f"{name}: eventSource {rec.get('eventSource')!r}"
        assert rec.get("eventType") == "AwsApiCall", f"{name}: eventType {rec.get('eventType')!r}"
        assert rec.get("eventCategory") == "Management", (
            f"{name}: eventCategory {rec.get('eventCategory')!r}"
        )
        assert rec.get("managementEvent") is True, (
            f"{name}: managementEvent {rec.get('managementEvent')!r}"
        )
        assert "errorCode" not in rec, f"{name} succeeded but recorded {rec.get('errorCode')!r}"
        assert rec.get("awsRegion") == _HUB_REGION, f"{name}: awsRegion {rec.get('awsRegion')!r}"
        assert rec.get("recipientAccountId") == ctx.account, (
            f"{name}: recipientAccountId is not this account ({len(str(rec.get('recipientAccountId')))} chars)"
        )

    upd = records[write_id]
    assert upd["readOnly"] is False, f"UpdateEnrollmentStatus readOnly {upd['readOnly']!r}"
    assert upd.get("requestParameters") == {"status": "Inactive"}, (
        f"UpdateEnrollmentStatus requestParameters {upd.get('requestParameters')!r}"
    )
    assert upd.get("responseElements") == {"status": "Inactive"}, (
        f"UpdateEnrollmentStatus responseElements {upd.get('responseElements')!r}"
    )
    lst = records[read_id]
    assert lst["readOnly"] is True, f"ListEnrollmentStatuses readOnly {lst['readOnly']!r}"
    assert lst.get("responseElements") is None, (
        f"ListEnrollmentStatuses responseElements {lst.get('responseElements')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
