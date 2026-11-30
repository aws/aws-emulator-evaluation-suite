"""update-preferences-is-audited-with-the-commitment-it-set."""

from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-preferences-is-audited-with-the-commitment-it-set"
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
# What an unset commitment means: the model documents ThreeYears and AllUpfront as the defaults.
_UNSET = {"term": "ThreeYears", "paymentOption": "AllUpfront"}
_COMMITMENTS = (
    {"term": "OneYear", "paymentOption": "NoUpfront"},
    {"term": "ThreeYears", "paymentOption": "PartialUpfront"},
)


def _request_id(response: dict) -> str:
    rid = response["ResponseMetadata"]["RequestId"]
    assert _UUID.fullmatch(rid or ""), f"the request id is not a UUID ({len(rid or '')} chars)"
    return rid


def _set_enrollment(hub, status: str) -> None:
    hub.update_enrollment_status(status=status)


def _put_commitment(hub, commitment: dict) -> None:
    hub.update_preferences(preferredCommitment=commitment)


def _trail_records(trail, wanted: dict[str, str], since: datetime.datetime) -> dict[str, dict]:
    """The delivered records among ``wanted`` ({request id: event name}), keyed by request id."""
    out: dict[str, dict] = {}
    for event_name in sorted(set(wanted.values())):
        request = {
            "LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": event_name}],
            "StartTime": since,
        }
        for _ in range(_MAX_PAGES):
            try:
                page = trail.lookup_events(**request)
            except ClientError as exc:
                if exc.response["Error"]["Code"] in _SLOWED:
                    break  # LookupEvents allows 2 calls a second; the next round reads again
                raise
            for item in page.get("Events", []):
                body = json.loads(item["CloudTrailEvent"])
                if wanted.get(body.get("requestID")) == event_name:
                    out[body["requestID"]] = body
            if not page.get("NextToken"):
                break
            request["NextToken"] = page["NextToken"]
    return out


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:eventing",
    "concern:representation",
    "dp:api",
    "plane:control",
    "plane:data",
    "resource:account-singleton:cost-optimization-hub-enrollment",
    "resource:account-singleton:cost-optimization-hub-preferences",
)
def run(ctx) -> None:
    """A preference change is recorded as a management write whose request and response carry the
    commitment set, and GetPreferences as a read-only event: the trail of who changed savings math.

    Reference: https://docs.aws.amazon.com/cost-management/latest/userguide/logging-with-cloudtrail.html
    """
    hub = ctx.client("cost-optimization-hub", region=_HUB_REGION)
    trail = ctx.client("cloudtrail", region=_HUB_REGION)
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    # Preferences exist only for an enrolled account: opt in, and put back what was there.
    items = hub.list_enrollment_statuses().get("items", [])
    enrolled = items[0]["status"] if items else "Inactive"
    if enrolled != "Active":
        hub.update_enrollment_status(status="Active")
        ctx.on_cleanup(lambda status=enrolled: _set_enrollment(hub, status))

    before = hub.get_preferences()
    held = before.get("preferredCommitment")
    # The API cannot unset a commitment, so an unset one is restored to the documented defaults.
    ctx.on_cleanup(lambda commitment=dict(held or _UNSET): _put_commitment(hub, commitment))
    target = next(c for c in _COMMITMENTS if c != held)

    write = hub.update_preferences(preferredCommitment=target)
    assert write.get("preferredCommitment") == target, (
        f"UpdatePreferences answered preferredCommitment {write.get('preferredCommitment')!r}, "
        f"sent {target!r}"
    )
    write_id = _request_id(write)
    read = hub.get_preferences()
    read_id = _request_id(read)
    assert read_id != write_id, "the write and the read answered with one request id"
    assert read.get("preferredCommitment") == target, (
        f"GetPreferences returned {read.get('preferredCommitment')!r} after setting {target!r}"
    )

    wanted = {write_id: "UpdatePreferences", read_id: "GetPreferences"}
    deadline = time.monotonic() + _DELIVERY_BUDGET_S
    got = _trail_records(trail, wanted, since)
    while set(got) != set(wanted):
        late = sorted(wanted[r] for r in wanted if r not in got)
        assert time.monotonic() < deadline, (
            f"no CloudTrail event for {late} within {_DELIVERY_BUDGET_S:.0f} s of the calls"
        )
        time.sleep(_POLL_S)
        got = _trail_records(trail, wanted, since)

    for rid, event_name in wanted.items():
        rec = got[rid]
        assert rec.get("eventSource") == _SOURCE, f"{event_name}: source {rec.get('eventSource')!r}"
        assert rec.get("eventCategory") == "Management", (
            f"{event_name}: eventCategory {rec.get('eventCategory')!r}"
        )
        assert rec.get("managementEvent") is True, (
            f"{event_name}: managementEvent {rec.get('managementEvent')!r}"
        )
        assert "errorCode" not in rec, f"{event_name} succeeded yet recorded {rec.get('errorCode')!r}"
        assert rec.get("recipientAccountId") == ctx.account, (
            f"{event_name}: the recipient account is not the caller's"
        )

    upd = got[write_id]
    assert upd["readOnly"] is False, f"UpdatePreferences readOnly {upd['readOnly']!r}"
    assert upd.get("requestParameters") == {"preferredCommitment": target}, (
        f"UpdatePreferences requestParameters {upd.get('requestParameters')!r}, sent {target!r}"
    )
    echoed = (upd.get("responseElements") or {}).get("preferredCommitment")
    assert echoed == target, f"UpdatePreferences responseElements commitment {echoed!r}"
    assert got[read_id]["readOnly"] is True, (
        f"GetPreferences readOnly {got[read_id]['readOnly']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
