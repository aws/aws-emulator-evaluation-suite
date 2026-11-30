"""asgdx-duplicate-health-check-ingress-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asgdx-duplicate-health-check-ingress-rejected"
GROUP = "validation"
SERVICES = ['ec2']

@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Re-applying an already-authorized ingress rule is rejected with the exact
    InvalidPermission.Duplicate message and leaves the rule set unchanged; revoking that rule and
    re-submitting it then succeeds, so the refusal tracked the one live rule, not the group.
    """
    ec2 = ctx.client("ec2")
    tok = ctx.unique_name("sim2real-asgdx-dup-")
    vpc = _vpc(ctx, tok)
    sg = _bare_sg(ctx, vpc, tok)
    port, cidr = 4000, "172.25.0.0/23"
    perm = [{"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "IpRanges": [{"CidrIp": cidr}]}]
    made = ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=perm)
    rule_id = made["SecurityGroupRules"][0]["SecurityGroupRuleId"]

    got = _error(lambda: ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=perm))
    expected = ("InvalidPermission.Duplicate",
                f'the specified rule "peer: {cidr}, TCP, from port: {port}, to port: {port}, '
                f'ALLOW" already exists')
    assert got == expected, f"re-authorizing the same rule must be {expected!r}, got {got!r}"
    rules = ec2.describe_security_group_rules(Filters=[{"Name": "group-id", "Values": [sg]}])["SecurityGroupRules"]
    ingress = [(r["IpProtocol"], r["FromPort"], r["ToPort"], r.get("CidrIpv4")) for r in rules if not r["IsEgress"]]
    assert ingress == [("tcp", 4000, 4000, "172.25.0.0/23")], f"after the rejected duplicate, ingress is {ingress!r}"

    ec2.revoke_security_group_ingress(GroupId=sg, SecurityGroupRuleIds=[rule_id])
    after_revoke = ec2.describe_security_group_rules(Filters=[{"Name": "group-id", "Values": [sg]}])["SecurityGroupRules"]
    assert [r for r in after_revoke if not r["IsEgress"]] == [], (
        f"revoking the rule must leave no ingress, got {after_revoke!r}")
    restored = ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=perm)
    assert restored["Return"] is True, f"the identical permission must succeed once the rule is gone: {restored!r}"
    rules = ec2.describe_security_group_rules(Filters=[{"Name": "group-id", "Values": [sg]}])["SecurityGroupRules"]
    ingress = [(r["IpProtocol"], r["FromPort"], r["ToPort"], r.get("CidrIpv4")) for r in rules if not r["IsEgress"]]
    assert ingress == [("tcp", 4000, 4000, "172.25.0.0/23")], (
        f"after revoke and re-authorize, ingress is {ingress!r}")


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=5.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result, or fail naming the last one."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; raises itself when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _teardown(fn, what: str, *, retry_codes=(), gone_codes=(), timeout_s=600.0) -> None:
    """Run one delete in an on_cleanup slot: retry the named transient refusals (a dependency still
    draining) within a bounded deadline, treat a not-found as done, and raise otherwise."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone_codes:
                return
            if code in retry_codes and time.monotonic() < deadline:
                time.sleep(10)
                continue
            raise RuntimeError(f"{what}: {code}: {exc}") from exc
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc


def _tag_spec(resource_type: str, name: str) -> list[dict]:
    return [{"ResourceType": resource_type, "Tags": [{"Key": "Name", "Value": name}]}]


def _vpc(ctx, tok: str) -> str:
    """A bare VPC to scope the resource to; nothing here needs a subnet."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="172.25.0.0/16", TagSpecifications=_tag_spec("vpc", tok))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}",
                                     retry_codes=("DependencyViolation",),
                                     gone_codes=("InvalidVpcID.NotFound",)))
    _poll(lambda: ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"], lambda s: s == "available",
          timeout_s=60.0, interval_s=2.0, description=f"vpc {vpc} available")
    return vpc


def _bare_sg(ctx, vpc: str, name: str) -> str:
    """A security group created with NO ingress rule: the scenario's fault, constructed."""
    ec2 = ctx.client("ec2")
    sg = ec2.create_security_group(GroupName=name, Description="sim2real asg diagnosis helper sg",
                                   VpcId=vpc, TagSpecifications=_tag_spec("security-group", name))["GroupId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_security_group(GroupId=sg), f"sg {sg}",
                                     retry_codes=("DependencyViolation",),
                                     gone_codes=("InvalidGroup.NotFound",)))
    return sg


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
