"""ingress-host-bits-form-of-an-existing-canonical-rule-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ingress-host-bits-form-of-an-existing-canonical-rule-rejected"
GROUP = "security-group-rules"
SERVICES = ["ec2"]

_CANONICAL = "10.20.0.0/16"
_HOST_BITS = "10.20.7.9/16"
_PORT = 443
_OTHER_PORT = 8443


def _shaped(value, pattern: str, what: str) -> str:
    """``value`` when it is a string of the documented id form; otherwise the check fails."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} is not of the form {pattern} (a {type(value).__name__} of "
        f"{len(value) if isinstance(value, str) else 0} chars)")
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


def _tcp(cidr: str, port: int) -> list[dict]:
    return [{"IpProtocol": "tcp", "FromPort": port, "ToPort": port,
             "IpRanges": [{"CidrIp": cidr}]}]


def _ingress(ec2, group_id: str) -> list[tuple[int, str]]:
    """Sorted (FromPort, CidrIpv4) of every ingress rule the group holds."""
    found = []
    pages = ec2.get_paginator("describe_security_group_rules").paginate(
        Filters=[{"Name": "group-id", "Values": [group_id]}])
    for page in pages:
        for rule in page["SecurityGroupRules"]:
            if not rule["IsEgress"]:
                found.append((rule["FromPort"], rule.get("CidrIpv4")))
    return sorted(found)


def _settle(ec2, group_id: str, want: list[tuple[int, str]], budget_s: float = 60.0):
    deadline = time.monotonic() + budget_s
    while True:
        seen = _ingress(ec2, group_id)
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"ingress rules never became {want!r}; last read {seen!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An ingress CIDR with host bits set is refused as a duplicate of the existing rule for its
    canonical block, leaving one rule; once that rule is revoked the same request is accepted.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AuthorizeSecurityGroupIngress.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-sgcanon-")

    def spec(kind: str) -> list[dict]:
        return [{"ResourceType": kind,
                 "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}]

    vpc_id = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _shaped(vpc_id, r"vpc-[0-9a-f]{8,17}", "the new VPC id")

    group_id = ec2.create_security_group(
        GroupName=name, Description="sim2real ingress canonical form", VpcId=vpc_id,
        TagSpecifications=spec("security-group"))["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group_id),
                             "InvalidGroup.NotFound"))
    _shaped(group_id, r"sg-[0-9a-f]{8,17}", "the new security group id")

    first = ec2.authorize_security_group_ingress(GroupId=group_id,
                                                 IpPermissions=_tcp(_CANONICAL, _PORT))
    stored = [r["CidrIpv4"] for r in first["SecurityGroupRules"]]
    assert stored == [_CANONICAL], f"the canonical rule was stored as {stored!r}"
    _settle(ec2, group_id, [(_PORT, _CANONICAL)])

    # Legal neighbour: the host-bits form on a port with no rule yet is accepted and canonicalised.
    other = ec2.authorize_security_group_ingress(GroupId=group_id,
                                                 IpPermissions=_tcp(_HOST_BITS, _OTHER_PORT))
    stored = [r["CidrIpv4"] for r in other["SecurityGroupRules"]]
    assert stored == [_CANONICAL], f"the host-bits form on a fresh port was stored as {stored!r}"

    got = _refused(lambda: ec2.authorize_security_group_ingress(
        GroupId=group_id, IpPermissions=_tcp(_HOST_BITS, _PORT)))
    want = ("InvalidPermission.Duplicate",
            f'the specified rule "peer: {_CANONICAL}, TCP, from port: {_PORT}, '
            f'to port: {_PORT}, ALLOW" already exists')
    assert got == want, f"the host-bits repeat of an existing rule answered {got!r}, want {want!r}"

    after = _settle(ec2, group_id, [(_PORT, _CANONICAL), (_OTHER_PORT, _CANONICAL)])
    assert after.count((_PORT, _CANONICAL)) == 1, f"the refused request added a rule: {after!r}"

    ec2.revoke_security_group_ingress(GroupId=group_id, IpPermissions=_tcp(_CANONICAL, _PORT))
    _settle(ec2, group_id, [(_OTHER_PORT, _CANONICAL)])

    retried = ec2.authorize_security_group_ingress(GroupId=group_id,
                                                   IpPermissions=_tcp(_HOST_BITS, _PORT))
    stored = [r["CidrIpv4"] for r in retried["SecurityGroupRules"]]
    assert stored == [_CANONICAL], f"the retried host-bits rule was stored as {stored!r}"
    _settle(ec2, group_id, [(_PORT, _CANONICAL), (_OTHER_PORT, _CANONICAL)])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
