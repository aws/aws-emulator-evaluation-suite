"""security-group-rules-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "security-group-rules-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["ec2"]

_PAGE = 5
_PORTS = list(range(7201, 7208))
_CODE = "InvalidPaginationToken"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn):
    """``(code, message, status)`` of the error ``fn`` raises; an answer raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(
        f"expected a refusal, got {len(answer.get('SecurityGroupRules', []))} rules back")


def _tagged(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": CHECK}]}]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A rules NextToken the service never issued is refused with its code and message, while the
    token the first page did issue continues the same query to exactly the rest of the group's rules.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeSecurityGroupRules.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-sgr-token-")

    vpc_id = ec2.create_vpc(CidrBlock="10.72.0.0/16",
                            TagSpecifications=_tagged("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"a VpcId of length {len(vpc_id)}"
    group_id = ec2.create_security_group(
        GroupName=name, Description="sim2real rules token", VpcId=vpc_id,
        TagSpecifications=_tagged("security-group", name))["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=group_id: ec2.delete_security_group(GroupId=g),
                             "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group_id), f"a GroupId of length {len(group_id)}"
    granted = ec2.authorize_security_group_ingress(
        GroupId=group_id,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": p, "ToPort": p,
                        "IpRanges": [{"CidrIp": "10.72.0.0/16"}]} for p in _PORTS])
    ingress_ids = {r["SecurityGroupRuleId"] for r in granted["SecurityGroupRules"]}
    shapeless = [i for i in ingress_ids if not re.fullmatch(r"sgr-[0-9a-f]{8,17}", i)]
    assert len(ingress_ids) == len(_PORTS) and not shapeless, (
        f"{len(_PORTS)} ports gave {len(ingress_ids)} rule ids, {len(shapeless)} not sgr- ids")
    group_filter = [{"Name": "group-id", "Values": [group_id]}]
    query = {"Filters": group_filter, "MaxResults": _PAGE}

    # One page large enough for the whole group, read until every authorized rule is listed.
    deadline = time.monotonic() + 60.0
    while True:
        whole = ec2.describe_security_group_rules(Filters=group_filter, MaxResults=1000)
        all_ids = {r["SecurityGroupRuleId"] for r in whole["SecurityGroupRules"]}
        if ingress_ids <= all_ids or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert ingress_ids <= all_ids and len(all_ids) == len(_PORTS) + 1, (
        f"the group listed {len(all_ids)} rules, not its {len(_PORTS)} ingress and 1 egress")
    assert "NextToken" not in whole, "a page of 1000 for one group's rules issued a NextToken"

    first = ec2.describe_security_group_rules(**query)
    issued = first.get("NextToken")
    assert isinstance(issued, str) and issued, (
        f"a first page of {len(first['SecurityGroupRules'])} of {len(all_ids)} rules issued "
        f"a NextToken of {type(issued).__name__}")

    forged = base64.b64encode(ctx.unique_name("sim2real-not-issued-").encode()).decode()
    assert issued != forged, "the issued NextToken equals the unissued one sent"
    code, message, status = _refused(
        lambda: ec2.describe_security_group_rules(NextToken=forged, **query))
    assert (code, message, status) == (_CODE, f"Next token '{forged}' is invalid", 400), (
        f"an unissued NextToken was refused as {code!r} {message!r} HTTP {status!r}")

    second = ec2.describe_security_group_rules(NextToken=issued, **query)
    first_ids = {r["SecurityGroupRuleId"] for r in first["SecurityGroupRules"]}
    second_ids = {r["SecurityGroupRuleId"] for r in second["SecurityGroupRules"]}
    assert "NextToken" not in second, "the continued page of the last rules issued a NextToken"
    assert not first_ids & second_ids, (
        f"the issued NextToken repeated {len(first_ids & second_ids)} rules of the first page")
    assert len(first_ids) == _PAGE and first_ids | second_ids == all_ids, (
        f"the first page ({len(first_ids)}) and its continuation ({len(second_ids)}) are not the "
        f"group's {len(all_ids)} rules")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
