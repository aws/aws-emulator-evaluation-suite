"""revoking-a-described-ingress-rule-by-its-properties-needs-no-description."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "revoking-a-described-ingress-rule-by-its-properties-needs-no-description"
GROUP = "security-group-rules"
SERVICES = ["ec2"]

_REVOKED_CIDR = "198.51.100.0/24"
_KEPT_CIDR = "203.0.113.0/24"


def _undo(fn, *gone_codes):
    """A cleanup calling ``fn``; only the resource's own not-found codes count as already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a call that succeeds raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _labels(kind, name):
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name},
                                            {"Key": "Name", "Value": name}]}]


def _ingress(ec2, group_id):
    rules, token = [], None
    while True:
        kw = {"Filters": [{"Name": "group-id", "Values": [group_id]}]}
        if token:
            kw["NextToken"] = token
        page = ec2.describe_security_group_rules(**kw)
        rules += page["SecurityGroupRules"]
        token = page.get("NextToken")
        if not token:
            return {r["SecurityGroupRuleId"]: (r.get("IpProtocol"), r.get("FromPort"), r.get("ToPort"),
                                               r.get("CidrIpv4"), r.get("Description"))
                    for r in rules if not r["IsEgress"]}


def _until(read, done, what, budget_s=60.0):
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget_s}s; last read {seen!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Revoking an ingress rule by protocol, ports and CIDR removes it even though it carries a description,
    reports the revoked rule's id, keeps its sibling, and a repeat fails with InvalidPermission.NotFound.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_RevokeSecurityGroupIngress.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-sgrevdesc-")

    vpc = ec2.create_vpc(CidrBlock="10.79.0.0/16", TagSpecifications=_labels("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    group = ec2.create_security_group(GroupName=name, Description=name, VpcId=vpc,
                                      TagSpecifications=_labels("security-group", name))["GroupId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_security_group(GroupId=group), "InvalidGroup.NotFound"))
    assert group.startswith("sg-"), f"CreateSecurityGroup returned a GroupId of shape {group[:3]!r}, expected sg-<hex>"

    granted = ec2.authorize_security_group_ingress(GroupId=group, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 8443, "ToPort": 8443,
        "IpRanges": [{"CidrIp": _REVOKED_CIDR, "Description": "partner range"},
                     {"CidrIp": _KEPT_CIDR, "Description": "office range"}],
    }])["SecurityGroupRules"]
    ids = {r["CidrIpv4"]: r["SecurityGroupRuleId"] for r in granted}
    assert set(ids) == {_REVOKED_CIDR, _KEPT_CIDR}, f"authorize returned rules for {sorted(ids)!r}"
    assert all(i.startswith("sgr-") for i in ids.values()) and ids[_REVOKED_CIDR] != ids[_KEPT_CIDR], (
        f"authorize returned SecurityGroupRuleIds of shapes {sorted(i[:4] for i in ids.values())!r}, "
        f"expected two distinct sgr-<hex>")
    _until(lambda: _ingress(ec2, group), lambda m: len(m) == 2, "the two authorized rules")

    target = [{"IpProtocol": "tcp", "FromPort": 8443, "ToPort": 8443, "IpRanges": [{"CidrIp": _REVOKED_CIDR}]}]
    out = ec2.revoke_security_group_ingress(GroupId=group, IpPermissions=target)
    assert out["Return"] is True and not out.get("UnknownIpPermissions"), (
        f"revoke answered Return={out['Return']!r} with {len(out.get('UnknownIpPermissions') or [])} unknown")
    revoked = [(r["SecurityGroupRuleId"] == ids[_REVOKED_CIDR], r["GroupId"] == group, r["IsEgress"],
                r["IpProtocol"], r["FromPort"], r["ToPort"], r["CidrIpv4"])
               for r in out["RevokedSecurityGroupRules"]]
    assert revoked == [(True, True, False, "tcp", 8443, 8443, _REVOKED_CIDR)], (
        f"RevokedSecurityGroupRules reads {revoked!r} (rule id match, group match, egress, protocol, "
        f"from, to, cidr)")

    left = _until(lambda: _ingress(ec2, group), lambda m: len(m) == 1, "the revocation")
    assert left == {ids[_KEPT_CIDR]: ("tcp", 8443, 8443, _KEPT_CIDR, "office range")}, (
        f"after the revocation the group's ingress rules are {sorted(left.values())!r}, "
        f"expected only {_KEPT_CIDR} with its description")

    code, message = _refusal(lambda: ec2.revoke_security_group_ingress(GroupId=group, IpPermissions=target))
    assert code == "InvalidPermission.NotFound", f"revoking the already revoked rule answered {code!r}"
    assert message == "The specified rule does not exist in this security group.", (
        f"the InvalidPermission.NotFound message was {message!r}")
    assert _ingress(ec2, group) == left, "the refused revocation changed the group's ingress rules"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
