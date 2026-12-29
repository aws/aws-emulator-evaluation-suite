"""firewall-create-and-delete-refusals-audited-with-their-codes-rejected."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "firewall-create-and-delete-refusals-audited-with-their-codes-rejected"
GROUP = "audit"
SERVICES = ["cloudtrail", "network-firewall"]

_SOURCE = "network-firewall.amazonaws.com"
# Event history delivers a management event about 5 minutes after the call on average; this
# bounds the wait, capped by the run's own time left.
_AUDIT_WAIT_S = 1200.0
_POLL_S = 2.0
# Reads back off to this pause, so a slow delivery costs a few dozen lookups at most.
_POLL_CAP_S = 20.0
_NOT_FOUND = "No object with the provided name or resource identifier was found"
# A Network Firewall request id is a lowercase UUID.
_REQUEST_ID = r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"


def _gone(undo, *codes: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _refusal(fn) -> tuple[str, str, str]:
    """(code, message, request id) of the refusal ``fn`` must raise; a success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _audited(ct, wanted: dict[str, str], since: datetime.datetime) -> dict[str, dict]:
    """``{eventName: record}`` for each wanted (eventName -> request id) pair delivered so far."""
    found: dict[str, dict] = {}
    for name, request_id in wanted.items():
        try:
            pages = ct.get_paginator("lookup_events").paginate(
                LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": name}],
                StartTime=since,
            )
            for page in pages:
                for event in page.get("Events", []):
                    record = json.loads(event["CloudTrailEvent"])
                    if record.get("requestID") == request_id:
                        found[name] = record
        except ClientError as exc:
            # LookupEvents admits about two calls a second per account: a throttled read has
            # simply found nothing yet.
            if exc.response["Error"]["Code"] != "ThrottlingException":
                raise
    return found


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A CreateFirewall naming a missing policy and a DeleteFirewall of an unknown name are each
    audited with their error code and message, beside the successful calls around them.

    Reference: https://docs.aws.amazon.com/network-firewall/latest/developerguide/logging-using-cloudtrail.html
    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html
    """
    nfw, ct, ec2 = ctx.client("network-firewall"), ctx.client("cloudtrail"), ctx.client("ec2")
    policy_name = ctx.unique_name("sim2real-xsvc-nfwct-pol-")
    firewall_name = ctx.unique_name("sim2real-xsvc-nfwct-fw-")
    labels = [{"Key": "sim2real", "Value": CHECK}]
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    vpc_id = ec2.create_vpc(
        CidrBlock="10.71.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": labels}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), (
        f"CreateVpc returned a VpcId of {len(vpc_id)} chars"
    )
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.71.4.0/24",
        TagSpecifications=[{"ResourceType": "subnet", "Tags": labels}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_gone(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                         "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]+", subnet_id), (
        f"CreateSubnet returned a SubnetId of {len(subnet_id)} chars"
    )

    made = nfw.create_firewall_policy(
        FirewallPolicyName=policy_name,
        FirewallPolicy={"StatelessDefaultActions": ["aws:forward_to_sfe"],
                        "StatelessFragmentDefaultActions": ["aws:forward_to_sfe"]},
        Tags=labels,
    )
    policy_arn = made["FirewallPolicyResponse"]["FirewallPolicyArn"]
    ctx.on_cleanup(_gone(lambda: nfw.delete_firewall_policy(FirewallPolicyArn=policy_arn),
                         "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws:network-firewall:{re.escape(ctx.region)}:{ctx.account}:firewall-policy/"
        rf"{re.escape(policy_name)}", policy_arn,
    ), "CreateFirewallPolicy returned an ARN not naming the policy in this account and Region"
    created_policy_id = made["ResponseMetadata"]["RequestId"]

    # The one broken input: a policy ARN of this account and Region that names no policy.
    missing_arn = f"{policy_arn}-absent"
    # Should AWS accept the request after all, the firewall it made is deleted.
    ctx.on_cleanup(_gone(lambda: nfw.delete_firewall(FirewallName=firewall_name),
                         "ResourceNotFoundException"))
    create_refusal = _refusal(lambda: nfw.create_firewall(
        FirewallName=firewall_name, FirewallPolicyArn=missing_arn, VpcId=vpc_id,
        SubnetMappings=[{"SubnetId": subnet_id}], Tags=labels,
    ))
    assert create_refusal[:2] == (
        "InvalidRequestException", f"firewall policy does not exist, parameter: [{missing_arn}]"
    ), f"CreateFirewall with a missing policy answered {create_refusal[:2]!r}"

    absent = _refusal(lambda: nfw.describe_firewall(FirewallName=firewall_name))
    assert absent[:2] == ("ResourceNotFoundException", _NOT_FOUND), (
        f"after the refused create, DescribeFirewall answered {absent[:2]!r}"
    )

    listed, first_list_id = set(), None
    for page in nfw.get_paginator("list_firewalls").paginate(VpcIds=[vpc_id]):
        first_list_id = first_list_id or page["ResponseMetadata"]["RequestId"]
        listed |= {f["FirewallName"] for f in page.get("Firewalls", [])}
    assert listed == set(), f"ListFirewalls for the new VPC named {sorted(listed)!r}"

    delete_refusal = _refusal(lambda: nfw.delete_firewall(FirewallName=firewall_name))
    assert delete_refusal[:2] == ("ResourceNotFoundException", _NOT_FOUND), (
        f"DeleteFirewall of a name never created answered {delete_refusal[:2]!r}"
    )

    wanted = {
        "CreateFirewallPolicy": created_policy_id,
        "CreateFirewall": create_refusal[2],
        "ListFirewalls": first_list_id,
        "DeleteFirewall": delete_refusal[2],
    }
    for event_name, request_id in wanted.items():
        assert isinstance(request_id, str) and re.fullmatch(_REQUEST_ID, request_id), (
            f"{event_name} answered with a request id that is not a UUID"
        )
    left = ctx.time_left()
    budget = _AUDIT_WAIT_S if left is None else max(5.0, min(_AUDIT_WAIT_S, left - 120.0))
    deadline = time.monotonic() + budget
    records, pause = _audited(ct, wanted, since), _POLL_S
    while set(records) != set(wanted):
        assert time.monotonic() < deadline, (
            f"within {budget:.0f} s CloudTrail delivered only {sorted(records)} of {sorted(wanted)}"
        )
        time.sleep(pause)
        pause = min(pause * 2, _POLL_CAP_S)
        pending = {k: v for k, v in wanted.items() if k not in records}
        records.update(_audited(ct, pending, since))

    for name, record in records.items():
        assert (record["eventSource"], record["eventName"], record["awsRegion"]) == (
            _SOURCE, name, ctx.region
        ), f"{name} was recorded as {record['eventSource']!r} {record['eventName']!r} in " \
           f"{record['awsRegion']!r}"
        assert record["recipientAccountId"] == ctx.account, (
            f"{name} was recorded for an account of shape {len(record['recipientAccountId'])} digits"
        )
        assert record["readOnly"] is (name == "ListFirewalls"), (
            f"{name} recorded readOnly={record['readOnly']!r}"
        )

    policy_event = records["CreateFirewallPolicy"]
    assert "errorCode" not in policy_event, f"CreateFirewallPolicy recorded {policy_event!r}"
    assert policy_event["requestParameters"]["firewallPolicyName"] == policy_name, (
        f"CreateFirewallPolicy recorded {policy_event['requestParameters']!r}"
    )
    assert "errorCode" not in records["ListFirewalls"], (
        f"ListFirewalls recorded {records['ListFirewalls']!r}"
    )

    create_event = records["CreateFirewall"]
    assert (create_event.get("errorCode"), create_event.get("errorMessage")) == create_refusal[:2], (
        f"the refused CreateFirewall was audited as {create_event.get('errorCode')!r} "
        f"{create_event.get('errorMessage')!r}"
    )
    sent = create_event["requestParameters"]
    assert (sent["firewallName"], sent["firewallPolicyArn"], sent["vpcId"]) == (
        firewall_name, missing_arn, vpc_id
    ), f"the refused CreateFirewall recorded requestParameters {sent!r}"
    assert create_event.get("responseElements") is None, (
        f"the refused CreateFirewall recorded responseElements {create_event['responseElements']!r}"
    )

    delete_event = records["DeleteFirewall"]
    assert (delete_event.get("errorCode"), delete_event.get("errorMessage")) == delete_refusal[:2], (
        f"the refused DeleteFirewall was audited as {delete_event.get('errorCode')!r} "
        f"{delete_event.get('errorMessage')!r}"
    )
    assert delete_event["requestParameters"]["firewallName"] == firewall_name, (
        f"the refused DeleteFirewall recorded {delete_event['requestParameters']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
