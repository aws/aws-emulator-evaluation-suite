"""asghc-authorize-duplicate-health-check-ingress-rejected."""

from __future__ import annotations

import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asghc-authorize-duplicate-health-check-ingress-rejected"
GROUP = "idempotency"
SERVICES = ["ec2"]

#: Teardown waits on dependents releasing: instance ENIs after termination, the NLB's ENI after
#: its delete (measured: 26 s), a target group still referenced by a listener.
_TEARDOWN_DEADLINE_S = 600


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """The fix (TCP 4000 from the NLB subnet's CIDR) is accepted once and admits the port; re-applying
    it in either request shape is refused InvalidPermission.Duplicate and the rule count does not move."""
    ec2 = ctx.client("ec2")
    tok = ctx.unique_name("sim2real-asghc-")
    net = _network(ctx, tok)
    sg = _cluster_sg(ctx, tok, net["vpc"])
    fix = [{"IpProtocol": "tcp", "FromPort": 4000, "ToPort": 4000,
            "IpRanges": [{"CidrIp": net["subnet_cidr"], "Description": "NLB health checks"}]}]

    perms = ec2.describe_security_groups(GroupIds=[sg])["SecurityGroups"][0]["IpPermissions"]
    assert _admits(perms, 4000) == [], "port 4000 is admitted before the fix"
    made = ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=fix)
    assert made["Return"] is True and len(made["SecurityGroupRules"]) == 1, f"fix: {made!r}"
    rule = made["SecurityGroupRules"][0]
    assert (rule["IpProtocol"], rule["FromPort"], rule["ToPort"], rule["CidrIpv4"],
            rule["IsEgress"]) == ("tcp", 4000, 4000, net["subnet_cidr"], False), f"rule: {rule!r}"
    perms = ec2.describe_security_groups(GroupIds=[sg])["SecurityGroups"][0]["IpPermissions"]
    hits = _admits(perms, 4000)
    assert [h["IpRanges"][0]["CidrIp"] for h in hits] == [net["subnet_cidr"]], (
        f"after the fix exactly the subnet CIDR should admit :4000: {hits!r}")

    dup = (f'the specified rule "peer: {net["subnet_cidr"]}, TCP, from port: 4000, to port: 4000, '
           'ALLOW" already exists')
    code, msg = _error(lambda: ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=fix))
    assert code == "InvalidPermission.Duplicate", f"re-applied fix was answered {code!r}: {msg!r}"
    assert msg == dup, f"re-applied fix message: {msg!r}"
    code, msg = _error(lambda: ec2.authorize_security_group_ingress(
        GroupId=sg, IpProtocol="tcp", FromPort=4000, ToPort=4000, CidrIp=net["subnet_cidr"]))
    assert code == "InvalidPermission.Duplicate", f"the flat-parameter form was answered {code!r}: {msg!r}"
    assert msg == dup, f"the flat-parameter form message: {msg!r}"
    rules = ec2.describe_security_group_rules(Filters=[{"Name": "group-id", "Values": [sg]}])[
        "SecurityGroupRules"]
    assert len([r for r in rules if not r["IsEgress"]]) == 4, (
        f"the refused duplicates changed the ingress rule count: {len(rules)} rules")


# ===== helpers =====
def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; raises itself when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _tagspec(kind: str, name: str) -> list[dict]:
    """Tag at create, in the same call: an EC2 resource's only cleanup handle is its tag."""
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "asghc"}]}]


def _retry_teardown(fn, what: str, *, codes=("DependencyViolation",), timeout_s=None) -> None:
    """Delete, retrying only while a DEPENDENT is still releasing (an ENI, a terminating instance).

    A failure raises, so the runner records it in cleanup_detail. A NotFound is success — the
    resource is already gone.
    """
    deadline = time.monotonic() + (timeout_s or _TEARDOWN_DEADLINE_S)
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code:
                return
            if code not in codes or time.monotonic() >= deadline:
                raise RuntimeError(f"{what}: {code}: {exc}") from exc
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc
        time.sleep(5)


def _usable_az(ctx, itype: str = "t3.micro") -> str:
    """An AZ that is available AND offers the instance type — both halves are load-bearing."""
    ec2 = ctx.client("ec2")
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [itype]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available AZ offers {itype!r}; offerings were {sorted(offered)!r}"
    return usable[0]


def _network(ctx, tok: str, cidr: str = "172.25.0.0/16", subnet_cidr: str = "172.25.0.0/23") -> dict:
    """The stack's VPC and its one isolated /23 subnet (no IGW, no NAT), torn down in reverse."""
    ec2 = ctx.client("ec2")
    az = _usable_az(ctx)
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", tok))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=subnet_cidr, AvailabilityZone=az,
                               TagSpecifications=_tagspec("subnet", tok))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                                           f"subnet {subnet}"))
    return {"vpc": vpc, "subnet": subnet, "az": az, "cidr": cidr, "subnet_cidr": subnet_cidr}


def _cluster_sg(ctx, tok: str, vpc: str) -> str:
    """The stack's instance security group: self-referencing rules ONLY.

    Ingress TCP 988, all traffic and TCP 1018-1023, each from the group itself; the default
    allow-all egress is replaced by the same three rules to itself plus all traffic to the
    region's S3 prefix list. No rule admits any IP range — that omission IS the fault.
    """
    ec2 = ctx.client("ec2")
    sg = ec2.create_security_group(
        GroupName=tok, Description="sim2real cluster instances", VpcId=vpc,
        TagSpecifications=_tagspec("security-group", tok))["GroupId"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: ec2.delete_security_group(GroupId=sg),
                                           f"security group {sg}"))
    self_rules = [
        {"IpProtocol": "tcp", "FromPort": 988, "ToPort": 988,
         "UserIdGroupPairs": [{"GroupId": sg, "Description": "Allow TCP 988 from self"}]},
        {"IpProtocol": "-1",
         "UserIdGroupPairs": [{"GroupId": sg, "Description": "Allow all traffic from self"}]},
        {"IpProtocol": "tcp", "FromPort": 1018, "ToPort": 1023,
         "UserIdGroupPairs": [{"GroupId": sg, "Description": "Allow TCP 1018-1023 from self"}]},
    ]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=self_rules)
    ec2.revoke_security_group_egress(
        GroupId=sg, IpPermissions=[{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    pl = _s3_prefix_list(ctx)
    ec2.authorize_security_group_egress(GroupId=sg, IpPermissions=[
        {k: v for k, v in r.items()} for r in self_rules] + [
        {"IpProtocol": "-1", "PrefixListIds": [{"PrefixListId": pl,
                                                "Description": "Allow all traffic to S3"}]}])
    return sg


def _s3_prefix_list(ctx) -> str:
    """The region's S3 managed prefix list — looked up, never a literal (the id is per region)."""
    pls = ctx.client("ec2").describe_managed_prefix_lists(Filters=[
        {"Name": "prefix-list-name", "Values": [f"com.amazonaws.{ctx.region}.s3"]}])["PrefixLists"]
    assert len(pls) == 1, f"expected one S3 managed prefix list, got {pls!r}"
    return pls[0]["PrefixListId"]


def _admits(perms: list[dict], port: int) -> list[dict]:
    """The ingress permissions that admit TCP `port` from an ADDRESS source (an IPv4/IPv6 range or
    a prefix list). A self-referencing group pair cannot admit an NLB's health-check traffic,
    which comes from the NLB's private address, not from a member of the group."""
    hits = []
    for p in perms:
        proto = p.get("IpProtocol")
        covers = proto == "-1" or (proto == "tcp" and p.get("FromPort", -1) <= port
                                   <= p.get("ToPort", -1))
        if covers and (p.get("IpRanges") or p.get("Ipv6Ranges") or p.get("PrefixListIds")):
            hits.append(p)
    return hits


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
