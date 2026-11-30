"""ec2mr-inv2-ipv6-only-ssh-ingress-is-invisible-to-the-ipv4-cidr-filter."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-inv2-ipv6-only-ssh-ingress-is-invisible-to-the-ipv4-cidr-filter"
GROUP = "ssh-reachability"
SERVICES = ["ec2"]

# Documentation ranges (RFC 5737 / RFC 3849): the filter-indexing behavior under test does not
# depend on the CIDR being universal, so neither family needs an any-address rule.
_V4_CIDR = "198.51.100.0/24"
_V6_CIDR = "2001:db8::/32"
_SSH_V4_RULE = ({"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                 "IpRanges": [{"CidrIp": _V4_CIDR}]},)
_SSH_FILTERS = [{"Name": "ip-permission.from-port", "Values": ["22"]},
                {"Name": "ip-permission.to-port", "Values": ["22"]},
                {"Name": "ip-permission.cidr", "Values": [_V4_CIDR]}]



@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An IPv6-only SSH rule is reachable through ip-permission.ipv6-cidr but absent from ip-permission.cidr.

    The two address families are indexed separately: a rule's IPv6 CIDR never lands in the IPv4
    list or matches an IPv4 CIDR filter, and a rule's IPv4 CIDR never matches an IPv6 CIDR filter.
    """
    region = ctx.region
    e = ctx.client("ec2", region=region)
    stem = ctx.unique_name("sim2real-mri2-6-")

    vpc = _vpc(ctx, region, stem + "-vpc")
    v6 = _sg(ctx, region, vpc, stem + "-v6", (
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
         "Ipv6Ranges": [{"CidrIpv6": _V6_CIDR}]},))
    v4 = _sg(ctx, region, vpc, stem + "-v4", _SSH_V4_RULE)

    perms = _poll_until(
        lambda: e.describe_security_groups(GroupIds=[v6])["SecurityGroups"][0]["IpPermissions"],
        lambda p: len(p) == 1,
        timeout_s=90.0, interval_s=2.0,
        description=f"the IPv6 group {v6} reports its one rule",
    )
    perm = perms[0]
    assert [r["CidrIpv6"] for r in perm.get("Ipv6Ranges") or []] == [_V6_CIDR], (
        f"the IPv6 rule reports Ipv6Ranges {perm.get('Ipv6Ranges')!r}, expected [{{'CidrIpv6': "
        f"{_V6_CIDR!r}}}]"
    )
    # An omission stays an omission: the IPv4 list is present and EMPTY, never populated with a
    # translated form of the IPv6 range.
    assert perm.get("IpRanges") == [], (
        f"the IPv6-only rule reports IpRanges {perm.get('IpRanges')!r}; an IPv6 range must not appear "
        f"in the IPv4 list"
    )

    v4_perms = e.describe_security_groups(GroupIds=[v4])["SecurityGroups"][0]["IpPermissions"]
    assert len(v4_perms) == 1, f"the IPv4 group reports {len(v4_perms)} rules: {v4_perms!r}"
    assert [r["CidrIp"] for r in v4_perms[0]["IpRanges"]] == [_V4_CIDR], (
        f"the IPv4 group's rule reports IpRanges {v4_perms[0].get('IpRanges')!r}"
    )
    assert (v4_perms[0].get("Ipv6Ranges") or []) == [], (
        f"the IPv4-only rule reports Ipv6Ranges {v4_perms[0].get('Ipv6Ranges')!r}"
    )

    by_v4 = {g["GroupId"] for g in e.describe_security_groups(
        Filters=_SSH_FILTERS)["SecurityGroups"]}
    assert v4 in by_v4, (
        f"positive control: the IPv4-scoped group {v4!r} must match the IPv4 filter triple; matched "
        f"{sorted(by_v4 & {v4, v6})!r}"
    )
    assert v6 not in by_v4, (
        f"the IPv6-only group {v6!r} was matched by ip-permission.cidr={_V4_CIDR}; the two address "
        f"families are being indexed together, so an IPv6-only rule answers an IPv4 audit"
    )

    by_v6 = {g["GroupId"] for g in e.describe_security_groups(Filters=[
        {"Name": "ip-permission.from-port", "Values": ["22"]},
        {"Name": "ip-permission.ipv6-cidr", "Values": [_V6_CIDR]}])["SecurityGroups"]}
    assert v6 in by_v6, (
        f"the IPv6-only group {v6!r} is not matched by ip-permission.ipv6-cidr={_V6_CIDR} either, so "
        f"it is simply not being filtered on; matched {sorted(by_v6 & {v4, v6})!r}"
    )
    assert v4 not in by_v6, (
        f"the IPv4-only group {v4!r} was matched by ip-permission.ipv6-cidr={_V6_CIDR}"
    )


def _poll_until(probe, predicate, *, timeout_s, interval_s=4.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")

def _vpc(ctx, region: str, name: str) -> str:
    """A minted VPC holding only the groups this check creates; security groups need no subnet.

    Registered for cleanup before any security group, so LIFO deletes every group first.
    """
    e = ctx.client("ec2", region=region)
    vid = e.create_vpc(
        CidrBlock="10.90.0.0/24",
        TagSpecifications=[{"ResourceType": "vpc",
                            "Tags": [{"Key": "sim2real-probe", "Value": name}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: e.delete_vpc(VpcId=vid))
    return vid

def _sg(ctx, region: str, vpc: str, name: str, perms=()):
    """A security group in `vpc`, with teardown registered before any ingress.

    Registered before the authorize so that a failing assertion between the two still deletes it.
    """
    e = ctx.client("ec2", region=region)
    gid = e.create_security_group(
        GroupName=name, Description=f"sim2real scenario probe {name}", VpcId=vpc,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real-probe", "Value": name}]}])["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg_net(ctx, region, gid))
    if perms:
        e.authorize_security_group_ingress(GroupId=gid, IpPermissions=list(perms))
    return gid

def _delete_sg_net(ctx, region: str, gid: str) -> None:
    """The on_cleanup slot for a security group: retry DependencyViolation, then raise.

    A group can briefly remain a referenced source in another rule's eventually-consistent view,
    which fails DeleteSecurityGroup with DependencyViolation; retry it bounded, and let anything
    else — including an exhausted retry budget — raise so a failed delete is never reported clean.
    """
    e = ctx.client("ec2", region=region)
    end = time.monotonic() + 300.0
    while True:
        try:
            e.delete_security_group(GroupId=gid)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or time.monotonic() >= end:
                raise
            time.sleep(10)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
