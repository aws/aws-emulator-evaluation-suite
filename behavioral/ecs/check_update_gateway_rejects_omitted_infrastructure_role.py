"""update-gateway-rejects-omitted-infrastructure-role."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-gateway-rejects-omitted-infrastructure-role"
GROUP = "gateways"
SERVICES = ["ecs"]

_MANAGED = {"aws:ResourceTag/AmazonECSManaged": "true"}
_ELB_ARNS = [
    "arn:aws:elasticloadbalancing:*:*:loadbalancer/app/*/*",
    "arn:aws:elasticloadbalancing:*:*:listener/app/*/*/*",
    "arn:aws:elasticloadbalancing:*:*:listener-rule/app/*/*/*/*",
    "arn:aws:elasticloadbalancing:*:*:targetgroup/*/*",
]
# The permissions a shared-ALB gateway uses to manage its own load balancers, groups and certificates.
_GATEWAY_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "elasticloadbalancing:CreateLoadBalancer", "elasticloadbalancing:CreateListener",
                "elasticloadbalancing:CreateRule", "elasticloadbalancing:CreateTargetGroup",
                "elasticloadbalancing:ModifyLoadBalancerAttributes",
                "elasticloadbalancing:ModifyTargetGroupAttributes",
                "elasticloadbalancing:ModifyListener", "elasticloadbalancing:ModifyRule",
                "elasticloadbalancing:SetRulePriorities", "elasticloadbalancing:SetSecurityGroups",
                "elasticloadbalancing:AddListenerCertificates",
                "elasticloadbalancing:RemoveListenerCertificates",
                "elasticloadbalancing:RegisterTargets", "elasticloadbalancing:DeregisterTargets",
                "elasticloadbalancing:DeleteLoadBalancer", "elasticloadbalancing:DeleteListener",
                "elasticloadbalancing:DeleteRule", "elasticloadbalancing:DeleteTargetGroup",
            ],
            "Resource": _ELB_ARNS,
            "Condition": {"StringEquals": _MANAGED},
        },
        {
            "Effect": "Allow",
            "Action": "elasticloadbalancing:AddTags",
            "Resource": _ELB_ARNS,
            "Condition": {"StringEquals": {"elasticloadbalancing:CreateAction": [
                "CreateLoadBalancer", "CreateListener", "CreateRule", "CreateTargetGroup",
            ]}},
        },
        {
            "Effect": "Allow",
            "Action": [
                "elasticloadbalancing:Describe*", "ec2:DescribeSecurityGroups",
                "ec2:DescribeSubnets", "ec2:DescribeVpcs", "ec2:DescribeNetworkInterfaces",
                "ec2:DescribeAvailabilityZones", "ec2:DescribeInternetGateways",
                "ec2:DescribeRouteTables", "acm:DescribeCertificate",
            ],
            "Resource": "*",
        },
        {"Effect": "Allow", "Action": "ec2:CreateSecurityGroup", "Resource": "arn:aws:ec2:*:*:vpc/*"},
        {
            "Effect": "Allow",
            "Action": [
                "ec2:CreateSecurityGroup", "ec2:AuthorizeSecurityGroupIngress",
                "ec2:AuthorizeSecurityGroupEgress", "ec2:CreateTags",
            ],
            "Resource": ["arn:aws:ec2:*:*:security-group/*", "arn:aws:ec2:*:*:security-group-rule/*"],
            "Condition": {"StringEquals": {"aws:RequestTag/AmazonECSManaged": "true"}},
        },
        {
            "Effect": "Allow",
            "Action": [
                "ec2:AuthorizeSecurityGroupIngress", "ec2:AuthorizeSecurityGroupEgress",
                "ec2:RevokeSecurityGroupIngress", "ec2:RevokeSecurityGroupEgress",
                "ec2:DeleteSecurityGroup",
            ],
            "Resource": ["arn:aws:ec2:*:*:security-group/*", "arn:aws:ec2:*:*:vpc/*"],
            "Condition": {"StringEquals": _MANAGED},
        },
        {
            "Effect": "Allow",
            "Action": ["acm:RequestCertificate", "acm:AddTagsToCertificate", "acm:DeleteCertificate"],
            "Resource": "arn:aws:acm:*:*:certificate/*",
        },
    ],
}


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


def _wait(read, done, ctx, *, what: str, cap_s: float = 300.0):
    """Read until ``done(value)``, bounded by ``cap_s`` and the check's time left."""
    left = ctx.time_left()
    budget = cap_s if left is None else min(cap_s, max(left - 30.0, 5.0))
    deadline = time.monotonic() + budget
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget:.0f}s; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _reaches(target: str):
    """A wait predicate true at ``target``; an UPDATE_FAILED read raises at once instead."""

    def done(gateway: dict) -> bool:
        if gateway["status"] == "UPDATE_FAILED":
            raise AssertionError(f"the gateway reads UPDATE_FAILED: {gateway.get('statusReason')!r}")
        return gateway["status"] == target

    return done


def _create_with_fresh_role(ecs, **kwargs) -> dict:
    """CreateGateway, retried at most 10 times while the new role propagates to ECS."""
    pause = 2.0
    for attempt in range(10):
        try:
            return ecs.create_gateway(**kwargs)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("InvalidParameterException", "AccessDeniedException") or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    raise AssertionError("unreachable")


def _gateway_gone(exc: ClientError) -> bool:
    """A deleted gateway reads back as a ClientException naming no gateway found."""
    err = exc.response["Error"]
    if err["Code"] == "GatewayNotFoundException":
        return True
    return err["Code"] == "ClientException" and err.get("Message", "").startswith("No gateway found")


def _delete_gateway(ecs, arn: str, role_arn: str) -> None:
    """Lift deletion protection, wait for that update to settle, then delete and wait until gone."""
    ecs.update_gateway(
        gateway=arn,
        infrastructureRoleArn=role_arn,
        deletionProtection=False,
        configuration={"hostSharedAlb": {"httpDesync": "strictest"}},
    )
    deadline = time.monotonic() + 120
    while ecs.describe_gateway(gateway=arn)["gateway"]["status"] == "UPDATE_IN_PROGRESS":
        if time.monotonic() > deadline:
            raise AssertionError("gateway still UPDATE_IN_PROGRESS 120s after lifting deletion protection")
        time.sleep(2)
    ecs.delete_gateway(gateway=arn)
    deadline = time.monotonic() + 240
    while True:
        try:
            status = ecs.describe_gateway(gateway=arn)["gateway"]["status"]
        except ClientError as exc:
            if _gateway_gone(exc):
                return
            raise
        if status == "DELETED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"gateway still {status!r} 240s after DeleteGateway")
        time.sleep(2)


def _require_gateway_gone(ecs, holder: list[str]) -> None:
    """Raise while the gateway still exists, so the role it uses is kept until it is gone."""
    for arn in holder:
        try:
            status = ecs.describe_gateway(gateway=arn)["gateway"]["status"]
        except ClientError as exc:
            if _gateway_gone(exc):
                continue
            raise
        if status != "DELETED":
            raise AssertionError(f"the gateway is still {status!r}; its role is kept")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, naming it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateGateway refuses a request that omits infrastructureRoleArn and leaves the gateway as it
    was, while the identical request naming the gateway's role is applied.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_UpdateGateway.html
    """
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    net = ctx.network()
    role_name = ctx.unique_name("sim2real-gwrole-")
    gw_name = ctx.unique_name("sim2real-gwnorole-")

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"}, "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    holder: list[str] = []

    def _drop_role() -> None:
        _require_gateway_gone(ecs, holder)
        iam.delete_role(RoleName=role_name)

    ctx.on_cleanup(_teardown(_drop_role, "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name, PolicyName="gateway-infrastructure",
        PolicyDocument=json.dumps(_GATEWAY_POLICY),
    )

    def _drop_policy() -> None:
        _require_gateway_gone(ecs, holder)
        iam.delete_role_policy(RoleName=role_name, PolicyName="gateway-infrastructure")

    ctx.on_cleanup(_teardown(_drop_policy, "NoSuchEntity"))

    gw_arn = _create_with_fresh_role(
        ecs,
        name=gw_name,
        infrastructureRoleArn=role_arn,
        deletionProtection=False,
        configuration={"hostSharedAlb": {
            "scheme": "internal",
            "networkConfiguration": {"subnets": net.subnet_ids[:2], "ipAddressType": "ipv4"},
            "httpDesync": "monitor",
        }},
        tags=[{"key": "sim2real", "value": CHECK}],
    )["gatewayArn"]
    holder.append(gw_arn)
    ctx.on_cleanup(_teardown(lambda: _delete_gateway(ecs, gw_arn, role_arn), "GatewayNotFoundException"))

    def _read() -> dict:
        return ecs.describe_gateway(gateway=gw_arn)["gateway"]

    start = _wait(_read, _reaches("ACTIVE"), ctx, what="the new gateway reaching ACTIVE")
    assert start["deletionProtection"] is False, (
        f"the gateway created without deletion protection reads {start.get('deletionProtection')!r}"
    )

    change = {"hostSharedAlb": {"httpDesync": "strictest"}}
    got = _refusal(lambda: ecs.update_gateway(
        gateway=gw_arn, deletionProtection=True, configuration=change,
    ))
    assert got == ("InvalidParameterException", "infrastructureRoleArn is required and cannot be blank"), (
        f"an UpdateGateway with no infrastructureRoleArn was refused with {got!r}"
    )
    unchanged = _read()
    for field in ("status", "deletionProtection", "configuration", "updatedAt"):
        assert unchanged.get(field) == start.get(field), (
            f"the refused update moved {field} from {start.get(field)!r} to {unchanged.get(field)!r}"
        )

    applied = ecs.update_gateway(
        gateway=gw_arn, infrastructureRoleArn=role_arn, deletionProtection=True, configuration=change,
    )
    assert applied["gatewayArn"] == gw_arn, "UpdateGateway with the role answered for another gateway"
    done = _wait(_read, _reaches("UPDATE_COMPLETE"), ctx, what="the accepted update reaching UPDATE_COMPLETE")
    assert done["deletionProtection"] is True, (
        f"the accepted update left deletionProtection {done.get('deletionProtection')!r}, expected True"
    )
    assert done["configuration"]["hostSharedAlb"]["httpDesync"] == "strictest", (
        f"the accepted update left httpDesync "
        f"{done['configuration']['hostSharedAlb'].get('httpDesync')!r}, expected 'strictest'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
