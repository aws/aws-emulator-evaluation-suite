"""firewall-create-list-delete-calls-are-audited-with-their-outcome."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "firewall-create-list-delete-calls-are-audited-with-their-outcome"
GROUP = "audit"
SERVICES = ["cloudtrail", "network-firewall"]

# Event history documents delivery within about 5 minutes on average, not as a bound.
_TRAIL_WAIT_S = 1200.0
_SOURCE = "network-firewall.amazonaws.com"
_REQUEST_ID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def _refused(fn) -> tuple[str, str, str]:
    """``(code, message, request id)`` of the refusal ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        rid = exc.response["ResponseMetadata"]["RequestId"]
        assert _REQUEST_ID.fullmatch(rid), f"the refusal carried request id {rid!r}"
        return err["Code"], err.get("Message", ""), rid
    raise AssertionError(f"the call was accepted: {answer!r}")


def _drop_firewall(nfw, name: str) -> None:
    """Delete the firewall a target wrongly created; the expected never-created one is not found."""
    try:
        nfw.delete_firewall(FirewallName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _records(ct, event_name: str, request_ids: set[str], since, deadline: float) -> dict:
    """``{requestID: record}`` of the ``event_name`` events delivered for ``request_ids``."""
    found, token = {}, None
    while True:
        args = {
            "LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": event_name}],
            "StartTime": since,
            "MaxResults": 50,
        }
        if token:
            args["NextToken"] = token
        try:
            page = ct.lookup_events(**args)
        except ClientError as exc:
            # event history allows 2 lookups per second; a throttled page is read on the next poll
            if exc.response["Error"]["Code"] != "ThrottlingException":
                raise
            return found
        for event in page.get("Events", []):
            body = json.loads(event["CloudTrailEvent"])
            if body.get("requestID") in request_ids:
                found[body["requestID"]] = body
        token = page.get("NextToken")
        if not token or time.monotonic() > deadline:
            return found


@tags(
    "axis:happy-path", "cap:c2", "concern:eventing", "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """CreateFirewall, ListFirewalls and DeleteFirewall each land in CloudTrail event history under
    their own request id, with the caller's error code on a refused call and none on an accepted one.

    Reference: https://docs.aws.amazon.com/network-firewall/latest/developerguide/logging-using-cloudtrail.html
    """
    nfw = ctx.client("network-firewall")
    ct = ctx.client("cloudtrail")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    name = ctx.unique_name("sim2real-xsvc-fw-")
    missing_policy = ctx.unique_name("sim2real-xsvc-nopol-")
    policy_arn = f"arn:aws:network-firewall:{ctx.region}:{ctx.account}:firewall-policy/{missing_policy}"

    ctx.on_cleanup(lambda n=name: _drop_firewall(nfw, n))
    # Neither a VPC nor a transit gateway is named, and the policy was never created, so the
    # create is refused before anything is provisioned.
    created = _refused(lambda: nfw.create_firewall(
        FirewallName=name, FirewallPolicyArn=policy_arn,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))
    assert created[:2] == (
        "InvalidRequestException",
        "You must provide either a VPC ID or a Transit Gateway ID, but not both. "
        "These parameters are mutually exclusive.",
    ), f"a create naming no VPC was answered {created[:2]!r}"

    listed = nfw.list_firewalls(MaxResults=100)
    list_id = listed["ResponseMetadata"]["RequestId"]
    assert _REQUEST_ID.fullmatch(list_id), f"the listing carried request id {list_id!r}"
    assert isinstance(listed["Firewalls"], list), f"the listing answered {listed['Firewalls']!r}"

    deleted = _refused(lambda: nfw.delete_firewall(FirewallName=name))
    assert deleted[:2] == (
        "ResourceNotFoundException",
        "No object with the provided name or resource identifier was found",
    ), f"deleting the never-created firewall was answered {deleted[:2]!r}"

    expected = {
        created[2]: ("CreateFirewall", False, "InvalidRequestException"),
        list_id: ("ListFirewalls", True, None),
        deleted[2]: ("DeleteFirewall", False, "ResourceNotFoundException"),
    }
    assert len(expected) == 3, f"the three calls did not carry three request ids: {expected!r}"

    left = ctx.time_left()
    left = _TRAIL_WAIT_S if left is None else left
    deadline = time.monotonic() + max(5.0, min(_TRAIL_WAIT_S, left - 60.0))
    seen: dict = {}
    pause = 2.0
    while True:
        for event_name in sorted({v[0] for v in expected.values()}):
            ids = {rid for rid, v in expected.items() if v[0] == event_name and rid not in seen}
            if ids:
                seen.update(_records(ct, event_name, ids, since, deadline))
        if set(seen) == set(expected):
            break
        assert time.monotonic() < deadline, (
            f"event history delivered {sorted(seen[r]['eventName'] for r in seen)!r} of "
            f"{sorted(v[0] for v in expected.values())!r}"
        )
        # poll-interval: lookups are rate limited and delivery takes minutes; backs off from 2 s
        time.sleep(pause)
        pause = min(30.0, pause * 1.5)

    for rid, (event_name, read_only, code) in expected.items():
        rec = seen[rid]
        got = (rec["eventSource"], rec["eventName"], rec["readOnly"], rec.get("errorCode"))
        assert got == (_SOURCE, event_name, read_only, code), (
            f"{event_name} was recorded as {got!r}"
        )
        assert rec["awsRegion"] == ctx.region, f"{event_name} recorded region {rec['awsRegion']!r}"
        assert rec["recipientAccountId"] == ctx.account, (
            f"{event_name} was recorded for another account"
        )
        assert rec["eventType"] == "AwsApiCall", f"{event_name} eventType {rec['eventType']!r}"
    create_params = seen[created[2]].get("requestParameters") or {}
    assert create_params.get("firewallName") == name, (
        f"the refused create was recorded with firewallName {create_params.get('firewallName')!r}"
    )
    assert create_params.get("firewallPolicyArn") == policy_arn, (
        f"the refused create recorded firewallPolicyArn {create_params.get('firewallPolicyArn')!r}"
    )
    assert not seen[created[2]].get("responseElements"), (
        f"the refused create was recorded with a response: {seen[created[2]]['responseElements']!r}"
    )
    delete_params = seen[deleted[2]].get("requestParameters") or {}
    assert delete_params.get("firewallName") == name, (
        f"the refused delete was recorded with firewallName {delete_params.get('firewallName')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
