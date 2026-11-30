"""ec2mr-inv2-default-security-group-opens-nothing-to-the-internet-in-any-region."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ec2mr-inv2-default-security-group-opens-nothing-to-the-internet-in-any-region"
GROUP = "environment-fidelity"
SERVICES = ["ec2"]

# These three regions are the claim itself: the asymmetry must hold independently of which
# region's VPC is read, not just in whichever region a suite happens to run in.
_REGIONS = ("us-east-1", "us-west-1", "us-west-2")
# The filter triple DescribeSecurityGroups must NOT match against the default group.
_SSH_FILTERS = [{"Name": "ip-permission.from-port", "Values": ["22"]},
                {"Name": "ip-permission.to-port", "Values": ["22"]},
                {"Name": "ip-permission.cidr", "Values": ["0.0.0.0/0"]}]



@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Every region's VPC default group admits only its own members inbound and allows everything
    outbound; it is read in the run's shared network, which the check never modifies.
    """
    for region in _REGIONS:
        e = ctx.client("ec2", region=region)

        vpc_id = ctx.network(region).vpc_id

        groups = e.describe_security_groups(Filters=[
            {"Name": "vpc-id", "Values": [vpc_id]},
            {"Name": "group-name", "Values": ["default"]}])["SecurityGroups"]
        assert len(groups) == 1, (
            f"{region}: the VPC {vpc_id!r} should have exactly one group named 'default', it "
            f"has {[g['GroupId'] for g in groups]!r}"
        )
        g = groups[0]
        assert g["VpcId"] == vpc_id, (
            f"{region}: the default group reports VpcId {g['VpcId']!r}, expected {vpc_id!r}"
        )
        assert g["Description"] == "default VPC security group", (
            f"{region}: the default group's description reads {g['Description']!r}"
        )

        ingress = g["IpPermissions"]
        assert len(ingress) == 1, (
            f"{region}: the default group must carry exactly one inbound rule, it carries "
            f"{len(ingress)}: {ingress!r}"
        )
        rule = ingress[0]
        assert rule["IpProtocol"] == "-1", (
            f"{region}: the default inbound rule reports IpProtocol {rule['IpProtocol']!r}, expected "
            f"'-1' (all protocols)"
        )
        assert [p["GroupId"] for p in rule.get("UserIdGroupPairs") or []] == [g["GroupId"]], (
            f"{region}: the default inbound rule must reference the group ITSELF and nothing else; it "
            f"references {[p.get('GroupId') for p in rule.get('UserIdGroupPairs') or []]!r}"
        )
        # The claim the task rests on: no internet source, in either address family.
        assert (rule.get("IpRanges") or []) == [], (
            f"{region}: the default inbound rule carries IPv4 ranges {rule.get('IpRanges')!r}; the "
            f"default group admits only its own members, so this list is empty"
        )
        assert (rule.get("Ipv6Ranges") or []) == [], (
            f"{region}: the default inbound rule carries IPv6 ranges {rule.get('Ipv6Ranges')!r}"
        )

        # And therefore the default group is not selected by the task's SSH-open filter triple.
        open_groups = {x["GroupId"] for x in e.describe_security_groups(
            Filters=_SSH_FILTERS)["SecurityGroups"]}
        assert g["GroupId"] not in open_groups, (
            f"{region}: the default group {g['GroupId']!r} was selected as SSH-open to the internet; "
            f"an instance placed in its VPC would then read as reachable"
        )

        # The asymmetry: outbound IS open. Without this the ingress assertions are satisfied by an
        # emulator that returns an empty rule set for everything.
        egress = g["IpPermissionsEgress"]
        assert len(egress) == 1, (
            f"{region}: the default group must carry exactly one outbound rule, it carries "
            f"{len(egress)}: {egress!r}"
        )
        out = egress[0]
        assert out["IpProtocol"] == "-1", (
            f"{region}: the default outbound rule reports IpProtocol {out['IpProtocol']!r}"
        )
        assert [r["CidrIp"] for r in out["IpRanges"]] == ["0.0.0.0/0"], (
            f"{region}: the default outbound rule reports IpRanges {out.get('IpRanges')!r}, expected "
            f"0.0.0.0/0 — the default group is permissive outbound and restrictive inbound, and an "
            f"emulator that returns the same rule set for both directions fails here"
        )
        assert (out.get("UserIdGroupPairs") or []) == [], (
            f"{region}: the default outbound rule references groups "
            f"{out.get('UserIdGroupPairs')!r}"
        )

# ===== helpers =====

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
