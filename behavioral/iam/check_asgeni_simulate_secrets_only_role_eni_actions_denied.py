"""asgeni-simulate-secrets-only-role-eni-actions-denied."""

from __future__ import annotations

import json
import sys
import time

from behavioral_harness import tags

CHECK = "asgeni-simulate-secrets-only-role-eni-actions-denied"
GROUP = "policy-evaluation"
SERVICES = ["iam"]

_ENI_ACTIONS = ["ec2:CreateNetworkInterface", "ec2:CreateNetworkInterfacePermission",
                "ec2:DescribeNetworkInterfaces", "ec2:DescribeSubnets",
                "ec2:DescribeSecurityGroups"]
_SECRETS_ACTIONS = ["secretsmanager:DescribeSecret", "secretsmanager:GetSecretValue"]


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The secrets-only role is implicitly denied every ENI action, and allowed its two secrets actions.

    In SimulatePrincipalPolicy the deny matches no statement, and each allow names the one inline
    policy that granted it.
    """
    iam = ctx.client("iam")
    role = _role(ctx)
    arn = iam.get_role(RoleName=role)["Role"]["Arn"]
    resp = iam.simulate_principal_policy(PolicySourceArn=arn,
                                         ActionNames=_ENI_ACTIONS + _SECRETS_ACTIONS)
    results = {r["EvalActionName"]: r for r in resp["EvaluationResults"]}
    assert sorted(results) == sorted(_ENI_ACTIONS + _SECRETS_ACTIONS), (
        f"the simulation evaluated {sorted(results)!r}"
    )
    for action in _SECRETS_ACTIONS:  # positive control
        r = results[action]
        assert r["EvalDecision"] == "allowed", f"{action} decided {r['EvalDecision']!r}"
        sources = [m.get("SourcePolicyId") for m in r.get("MatchedStatements") or []]
        assert len(sources) == 1 and sources[0].endswith("secrets-read"), (
            f"{action} was allowed by {sources!r}, expected the one inline policy"
        )
    for action in _ENI_ACTIONS:
        r = results[action]
        assert r["EvalDecision"] == "implicitDeny", (
            f"{action} decided {r['EvalDecision']!r} for a role with no ec2 statement, "
            f"expected implicitDeny"
        )
        assert not r.get("MatchedStatements"), (
            f"{action}'s implicit deny names matched statements {r['MatchedStatements']!r}"
        )


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error_code(fn) -> str:
    """The AWS error code fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _code_or_ok(fn) -> str:
    """The AWS error code fn() raises, or "OK" when it succeeds -- for polling to a refusal."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "OK"


def _tags(ctx, extra=None) -> list[dict]:
    """The tags every EC2 resource here carries at create time, so a leftover can be found by tag."""
    return [{"Key": "sim2real", "Value": CHECK},
            {"Key": "Name", "Value": ctx.unique_name("sim2real-asgeni-")}] + list(extra or [])


def _spec(ctx, rtype: str, extra=None) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": _tags(ctx, extra)}]


_ALREADY_GONE = {"NoSuchEntity", "InvalidGroup.NotFound", "InvalidSubnetID.NotFound",
                 "InvalidVpcID.NotFound", "InvalidNetworkInterfaceID.NotFound",
                 "InvalidLaunchTemplateName.NotFoundException", "InvalidLaunchTemplateId.NotFound"}


def _quiet(fn) -> None:
    """Run one teardown step; report, never raise, so the next step still runs.

    A resource the check already deleted on its happy path answers not-found here; that is not a
    leak and is not reported as one.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in _ALREADY_GONE:
            raise RuntimeError(f"teardown step failed: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(f"teardown step failed: {type(exc).__name__}: {exc}") from exc


def _vpc(ctx, cidr: str = "10.77.0.0/16") -> dict:
    """A tagged VPC whose delete is registered before anything placed in it."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_spec(ctx, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_vpc(VpcId=vpc)))
    az = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}],
    )["AvailabilityZones"][0]["ZoneName"]
    return {"vpc": vpc, "az": az, "cidr": cidr}


def _subnet(ctx, net: dict, index: int, extra_tags=None) -> str:
    ec2 = ctx.client("ec2")
    base = net["cidr"].split(".")
    cidr = f"{base[0]}.{base[1]}.{index}.0/24"
    sub = ec2.create_subnet(VpcId=net["vpc"], CidrBlock=cidr, AvailabilityZone=net["az"],
                            TagSpecifications=_spec(ctx, "subnet", extra_tags))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_subnet(SubnetId=sub)))
    return sub


def _sg(ctx, net: dict, extra_tags=None) -> str:
    ec2 = ctx.client("ec2")
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-asgeni-"), Description="sim2real asgeni probe",
        VpcId=net["vpc"], TagSpecifications=_spec(ctx, "security-group", extra_tags))["GroupId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_security_group(GroupId=sg)))
    return sg


def _deleted_sg(ctx, net: dict) -> str:
    """A well-formed security-group id that EXISTED in this region and no longer does.

    Minted rather than typed: EC2 ids carry internal structure, so a hand-typed hex string can be
    refused as Malformed instead of NotFound -- a different claim.
    """
    ec2 = ctx.client("ec2")
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-asgeni-gone-"), Description="sim2real asgeni gone",
        VpcId=net["vpc"], TagSpecifications=_spec(ctx, "security-group"))["GroupId"]
    ec2.delete_security_group(GroupId=sg)
    _poll(lambda: _code_or_ok(lambda: ec2.describe_security_groups(GroupIds=[sg])),
          lambda c: c != "OK", timeout_s=60.0, description=f"deleted group {sg} stops describing")
    return sg


def _deleted_subnet(ctx, net: dict, index: int) -> str:
    """A well-formed subnet id that EXISTED in this VPC and no longer does."""
    ec2 = ctx.client("ec2")
    base = net["cidr"].split(".")
    sub = ec2.create_subnet(VpcId=net["vpc"], CidrBlock=f"{base[0]}.{base[1]}.{index}.0/24",
                            TagSpecifications=_spec(ctx, "subnet"))["Subnet"]["SubnetId"]
    ec2.delete_subnet(SubnetId=sub)
    _poll(lambda: _code_or_ok(lambda: ec2.describe_subnets(SubnetIds=[sub])),
          lambda c: c != "OK", timeout_s=60.0, description=f"deleted subnet {sub} stops describing")
    return sub


def _vpc_enis(ctx, vpc: str) -> list[str]:
    resp = ctx.client("ec2").describe_network_interfaces(
        Filters=[{"Name": "vpc-id", "Values": [vpc]}])
    return sorted(e["NetworkInterfaceId"] for e in resp["NetworkInterfaces"])


_SECRETS_ONLY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow",
                   "Action": ["secretsmanager:DescribeSecret", "secretsmanager:GetSecretValue"],
                   "Resource": "*"}],
}


def _trust(principal: dict) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]})


def _role(ctx, *, principal=None, inline=None, policy_name="secrets-read") -> str:
    """A role (EC2 trust by default) with one inline policy; teardown registered in order."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-asgeni-role-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trust(
        principal or {"Service": "ec2.amazonaws.com"}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _quiet(lambda: iam.delete_role(RoleName=name)))
    if inline is not False:
        iam.put_role_policy(RoleName=name, PolicyName=policy_name,
                            PolicyDocument=json.dumps(inline or _SECRETS_ONLY))
        ctx.on_cleanup(lambda: _quiet(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName=policy_name)))
    return name


def _profile(ctx, role: str | None) -> dict:
    """An instance profile holding `role` (or none); teardown registered in order."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-asgeni-prof-")
    prof = iam.create_instance_profile(InstanceProfileName=name)["InstanceProfile"]
    ctx.on_cleanup(lambda: _quiet(lambda: iam.delete_instance_profile(InstanceProfileName=name)))
    if role:
        iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=role)
        ctx.on_cleanup(lambda: _quiet(lambda: iam.remove_role_from_instance_profile(
            InstanceProfileName=name, RoleName=role)))
    return {"name": name, "arn": prof["Arn"]}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
