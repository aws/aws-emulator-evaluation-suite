"""asgdx-health-check-ingress-fix-round-trips-and-revokes-by-rule-id."""

from __future__ import annotations

import sys
import time

from behavioral_harness import tags

CHECK = "asgdx-health-check-ingress-fix-round-trips-and-revokes-by-rule-id"
GROUP = "lifecycle"
SERVICES = ['ec2']

@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TCP 4000 from 172.25.0.0/23 authorised on an ingress-less SG returns a rule id that reads
    back identically via DescribeSecurityGroups and DescribeSecurityGroupRules, and revoking BY
    THAT RULE ID restores IpPermissions == [].
    """
    ec2 = ctx.client("ec2")
    tok = ctx.unique_name("sim2real-asgdx-fix-")
    vpc = _vpc(ctx, tok)
    sg = _bare_sg(ctx, vpc, tok)
    out = ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 4000, "ToPort": 4000, "IpRanges": [{"CidrIp": "172.25.0.0/23"}]}])
    returned = out.get("SecurityGroupRules") or []
    assert len(returned) == 1, f"AuthorizeSecurityGroupIngress returned {len(returned)} rules: {returned!r}"
    rule_id = returned[0]["SecurityGroupRuleId"]

    perms = ec2.describe_security_groups(GroupIds=[sg])["SecurityGroups"][0]["IpPermissions"]
    flat = [(p["IpProtocol"], p.get("FromPort"), p.get("ToPort"), [r["CidrIp"] for r in p["IpRanges"]]) for p in perms]
    assert flat == [("tcp", 4000, 4000, ["172.25.0.0/23"])], f"IpPermissions after the fix: {flat!r}"
    by_id = ec2.describe_security_group_rules(SecurityGroupRuleIds=[rule_id])["SecurityGroupRules"]
    shape = [(r["GroupId"], r["IsEgress"], r["IpProtocol"], r["FromPort"], r["ToPort"], r.get("CidrIpv4")) for r in by_id]
    assert shape == [(sg, False, "tcp", 4000, 4000, "172.25.0.0/23")], f"rule {rule_id} resolves to {shape!r}"

    ec2.revoke_security_group_ingress(GroupId=sg, SecurityGroupRuleIds=[rule_id])
    after = ec2.describe_security_groups(GroupIds=[sg])["SecurityGroups"][0]["IpPermissions"]
    assert after == [], f"revoking {rule_id} left ingress {after!r}"


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=5.0, description="condition"):
    """Poll probe() until predicate(result) holds; return it, or fail naming the last result."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _teardown(fn, what: str, *, retry_codes=(), gone_codes=(), timeout_s=600.0) -> None:
    """Run one delete in an on_cleanup slot: retry the named transient refusals (a dependency still
    draining) within a bounded deadline, treat a not-found as done, and raise otherwise."""
    from botocore.exceptions import ClientError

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
            teardown_code = exc.response.get("Error", {}).get("Code", "")
            if (
                not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
            ):
                raise RuntimeError(f"{what}: {code}: {exc}") from exc
            return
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
