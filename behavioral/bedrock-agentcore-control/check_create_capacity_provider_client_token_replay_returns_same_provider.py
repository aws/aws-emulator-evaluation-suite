"""create-capacity-provider-client-token-replay-returns-same-provider."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-capacity-provider-client-token-replay-returns-same-provider"
GROUP = "idempotency"
SERVICES = ["bedrock-agentcore-control"]

_EC2_TAGGED = {"Null": {"aws:RequestTag/bedrock-agentcore:capacity-provider-id": "false"}}
_EC2_MANAGED = {"StringEquals": {"ec2:ManagedResourceOperator": "bedrock-agentcore.amazonaws.com"}}
_ASG = "arn:*:autoscaling:*:*:autoScalingGroup:*:autoScalingGroupName/agentcore-managed-instances-*"
_RULE = "arn:*:events:*:*:rule/agentcore-lifecycle-events-*"
_EC2_CREATED = [
    "arn:aws:ec2:*:*:fleet/*", "arn:aws:ec2:*:*:instance/*", "arn:aws:ec2:*:*:network-interface/*",
    "arn:aws:ec2:*:*:volume/*", "arn:aws:ec2:*:*:launch-template/*",
]

# The EC2 and Auto Scaling permissions AgentCore documents for a capacity provider's operator role.
_OPERATOR_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Resource": "*", "Action": [
            "ec2:DescribeAvailabilityZones", "ec2:DescribeCapacityReservations",
            "ec2:DescribeInstances", "ec2:DescribeInstanceStatus",
            "ec2:DescribeInstanceTypeOfferings", "ec2:DescribeInstanceTypes",
            "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets", "ec2:DescribeVolumes",
            "ec2:DescribeLaunchTemplateVersions", "ec2:DescribeNetworkInterfaces",
            "autoscaling:DescribeAutoScalingInstances", "autoscaling:DescribeAutoScalingGroups"]},
        {"Effect": "Allow", "Action": ["events:DescribeRule"], "Resource": _RULE},
        {"Effect": "Allow", "Action": ["ec2:CreateVolume"], "Resource": ["arn:aws:ec2:*:*:volume/*"],
         "Condition": _EC2_TAGGED},
        {"Effect": "Allow", "Action": ["ec2:AttachVolume"], "Condition": _EC2_MANAGED,
         "Resource": ["arn:aws:ec2:*:*:volume/*", "arn:aws:ec2:*:*:instance/*"]},
        {"Effect": "Allow", "Action": ["ec2:CreateLaunchTemplate"],
         "Resource": ["arn:aws:ec2:*:*:launch-template/*"], "Condition": _EC2_TAGGED},
        {"Effect": "Allow", "Action": ["ec2:CreateLaunchTemplateVersion", "ec2:ModifyLaunchTemplate"],
         "Resource": ["arn:aws:ec2:*:*:launch-template/*"], "Condition": _EC2_MANAGED},
        {"Effect": "Allow", "Action": ["autoscaling:CreateAutoScalingGroup"], "Resource": _ASG,
         "Condition": _EC2_TAGGED},
        {"Effect": "Allow", "Resource": _ASG, "Action": [
            "autoscaling:UpdateAutoScalingGroup", "autoscaling:PutLifecycleHook",
            "autoscaling:CompleteLifecycleAction", "autoscaling:LaunchInstances"],
         "Condition": {"Null": {"aws:ResourceTag/bedrock-agentcore:capacity-provider-id": "false"}}},
        {"Effect": "Allow", "Action": ["ec2:RunInstances", "ec2:CreateNetworkInterface", "ec2:CreateFleet"],
         "Resource": ["arn:aws:ec2:*:*:subnet/*", "arn:aws:ec2:*:*:security-group/*"]},
        {"Effect": "Allow", "Action": ["ec2:RunInstances", "ec2:CreateFleet"],
         "Resource": ["arn:aws:ec2:*:*:image/*"], "Condition": {"StringEquals": {"ec2:Owner": "amazon"}}},
        {"Effect": "Allow", "Action": ["ec2:CreateFleet"], "Resource": ["arn:aws:ec2:*:*:fleet/*"]},
        {"Effect": "Allow", "Action": ["ec2:CreateFleet", "ec2:RunInstances"],
         "Resource": ["arn:aws:ec2:*:*:launch-template/*"],
         "Condition": {"Null": {"aws:ResourceTag/bedrock-agentcore:capacity-provider-id": "false"}}},
        {"Effect": "Allow", "Action": ["ec2:CreateFleet", "ec2:RunInstances"], "Condition": _EC2_TAGGED,
         "Resource": ["arn:aws:ec2:*:*:instance/*", "arn:aws:ec2:*:*:network-interface/*",
                      "arn:aws:ec2:*:*:volume/*"]},
        {"Effect": "Allow", "Action": ["ec2:CreateTags"], "Resource": _EC2_CREATED,
         "Condition": {"StringEquals": {"ec2:CreateAction": [
             "CreateFleet", "CreateLaunchTemplate", "RunInstances", "CreateVolume",
             "CreateNetworkInterface"]}}},
        {"Effect": "Allow", "Action": ["ec2:CreateTags"], "Resource": _EC2_CREATED,
         "Condition": {**_EC2_MANAGED, "ForAllValues:StringLike": {"aws:TagKeys": "bedrock-agentcore:*"}}},
        {"Effect": "Allow", "Action": ["ec2:AttachNetworkInterface"], "Condition": _EC2_MANAGED,
         "Resource": ["arn:aws:ec2:*:*:instance/*", "arn:aws:ec2:*:*:network-interface/*"]},
        {"Effect": "Allow", "Action": ["events:PutRule", "events:PutTargets", "events:RemoveTargets"],
         "Resource": _RULE,
         "Condition": {"StringEquals": {"events:ManagedBy": "bedrock-agentcore.amazonaws.com"}}},
        {"Effect": "Allow", "Action": ["iam:CreateServiceLinkedRole"], "Resource": [
            "arn:aws:iam::*:role/aws-service-role/autoscaling.amazonaws.com/AWSServiceRoleForAutoScaling"]},
        {"Effect": "Allow", "Action": ["iam:PassRole"], "Resource": [
            "arn:aws:iam::*:role/AmazonBedrockAgentCoreCapacityProviderDefaultInstanceRole*",
            "arn:aws:iam::*:role/service-role/AmazonBedrockAgentCoreCapacityProviderDefaultInstanceRole*"],
         "Condition": {"StringLike": {"iam:PassedToService": "ec2.*"}}},
    ],
}


def _pattern_name(ctx, hint: str) -> str:
    """A name matching ^[a-zA-Z][a-zA-Z0-9_]{0,47}$."""
    return "".join(c for c in ctx.unique_name(f"sim2real_{hint}_") if c.isalnum() or c == "_")[:48]


def _client_token(ctx, hint: str) -> str:
    """An idempotency token of 33 to 256 letters and digits."""
    raw = ctx.unique_name(f"tok{hint}") + ctx.unique_name("x")
    return "".join(c for c in raw if c.isalnum()).ljust(40, "0")


def _operator_role(ctx) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-cptok-op-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="operator",
                        PolicyDocument=json.dumps(_OPERATOR_POLICY))
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="operator"), "NoSuchEntity"))
    return arn


def _gone_ok(undo, *not_found: str):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise
    return run_undo


def _when_role_usable(fn):
    """Call fn, retrying (at most 8 times, backing off) while the new operator role is not yet
    accepted by the service."""
    delay = 2.0
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            pending = err["Code"] == "ValidationException" and "role" in err.get("Message", "").lower()
            if not pending or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 1.6, 15.0)
    raise AssertionError("unreachable")


def _remove_provider(bac, provider_id: str, budget_s: float = 600.0) -> None:
    """Delete the provider and wait until it is gone, so its operator role outlives it."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        try:
            status = bac.get_capacity_provider(capacityProviderId=provider_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status not in ("CREATING", "UPDATING", "DELETING"):
            try:
                bac.delete_capacity_provider(capacityProviderId=provider_id)
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code != "ConflictException":
                    raise
        if time.monotonic() > deadline:
            raise AssertionError(f"capacity provider still present after {budget_s}s (status {status!r})")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _settled(ctx, bac, provider_id: str) -> dict:
    """GetCapacityProvider once the provider leaves CREATING/UPDATING."""
    left = ctx.time_left()
    budget_s = 420.0 if left is None else max(30.0, min(420.0, left - 120.0))
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        got = bac.get_capacity_provider(capacityProviderId=provider_id)
        if got["status"] not in ("CREATING", "UPDATING"):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"capacity provider still {got['status']!r} after {budget_s:.0f}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _ids_named(bac, name: str) -> list:
    ids = []
    for page in bac.get_paginator("list_capacity_providers").paginate():
        ids.extend(p["capacityProviderId"] for p in page["capacityProviders"] if p["name"] == name)
    return ids


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateCapacityProvider repeated with its clientToken and identical parameters returns the
    same provider and creates no second one, while the same request under a fresh token does.
    """
    bac = ctx.client("bedrock-agentcore-control")
    net = ctx.network()
    role_arn = _operator_role(ctx)
    name = _pattern_name(ctx, "cptok")
    token = _client_token(ctx, "a")

    def create(client_token: str) -> dict:
        return bac.create_capacity_provider(
            name=name,
            clientToken=client_token,
            permissionsConfiguration={"capacityProviderOperatorRoleArn": role_arn},
            computeConfiguration={"ec2Configuration": {
                "launchTemplateSource": {"launchParameters": {
                    "operatingSystem": "LINUX_X86_64",
                    "instanceRequirements": {"allowedInstanceTypes": ["m5.large"]},
                }},
                "vpcConfiguration": {"subnets": [net.subnet_ids[0]],
                                     "securityGroups": [net.security_group_id]},
            }},
            tags={"sim2real": CHECK},
        )

    first = _when_role_usable(lambda: create(token))
    first_id = first["capacityProviderId"]
    ctx.on_cleanup(lambda pid=first_id: _remove_provider(bac, pid))

    replay = create(token)
    if replay["capacityProviderId"] != first_id:
        ctx.on_cleanup(lambda pid=replay["capacityProviderId"]: _remove_provider(bac, pid))
    assert replay["capacityProviderId"] == first_id, (
        f"a replay under the same clientToken returned a different provider id "
        f"(shape {replay['capacityProviderId'][:len(name)]!r}...), expected the original"
    )
    assert replay["capacityProviderArn"] == first["capacityProviderArn"], (
        "a replay under the same clientToken returned a different provider ARN"
    )
    assert replay["name"] == name, f"replay answered name {replay['name']!r}, expected {name!r}"

    ready = _settled(ctx, bac, first_id)
    assert ready["status"] == "READY", (
        f"the provider settled in {ready['status']!r} ({ready.get('statusCode')!r}: "
        f"{ready.get('statusReason')!r}), expected 'READY'"
    )
    listed = _ids_named(bac, name)
    assert listed == [first_id], (
        f"ListCapacityProviders shows {len(listed)} provider(s) named after the token replay, expected 1"
    )

    # The same request under a new token is a new create: names are not unique, so the replay
    # above was deduplicated by its token alone.
    other = create(_client_token(ctx, "b"))
    other_id = other["capacityProviderId"]
    ctx.on_cleanup(lambda pid=other_id: _remove_provider(bac, pid))
    assert other_id != first_id, "a fresh clientToken returned the original provider instead of a new one"
    other_ready = _settled(ctx, bac, other_id)
    assert other_ready["status"] == "READY", (
        f"the second provider settled in {other_ready['status']!r}, expected 'READY'"
    )
    assert sorted(_ids_named(bac, name)) == sorted([first_id, other_id]), (
        "ListCapacityProviders does not show exactly the two providers created under distinct tokens"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
