"""delete-capacity-provider-repeated-client-token-has-no-second-effect."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-capacity-provider-repeated-client-token-has-no-second-effect"
GROUP = "idempotency"
SERVICES = ["bedrock-agentcore-control"]

_OPERATOR_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "ec2:DescribeAvailabilityZones",
                "ec2:DescribeCapacityReservations",
                "ec2:DescribeInstances",
                "ec2:DescribeInstanceStatus",
                "ec2:DescribeInstanceTypeOfferings",
                "ec2:DescribeInstanceTypes",
                "ec2:DescribeSecurityGroups",
                "ec2:DescribeSubnets",
                "ec2:DescribeVolumes",
                "ec2:DescribeLaunchTemplateVersions",
                "ec2:DescribeNetworkInterfaces",
                "autoscaling:DescribeAutoScalingInstances",
                "autoscaling:DescribeAutoScalingGroups"
            ],
            "Resource": "*"
        },
        {
            "Effect": "Allow",
            "Action": [
                "events:DescribeRule"
            ],
            "Resource": "arn:*:events:*:*:rule/agentcore-lifecycle-events-*"
        },
        {
            "Effect": "Allow",
            "Action": [
                "ec2:CreateVolume"
            ],
            "Resource": [
                "arn:aws:ec2:*:*:volume/*"
            ],
            "Condition": {
                "Null": {
                    "aws:RequestTag/bedrock-agentcore:capacity-provider-id": "false"
                }
            }
        },
        {
            "Effect": "Allow",
            "Action": [
                "ec2:AttachVolume"
            ],
            "Resource": [
                "arn:aws:ec2:*:*:volume/*",
                "arn:aws:ec2:*:*:instance/*"
            ],
            "Condition": {
                "StringEquals": {
                    "ec2:ManagedResourceOperator": "bedrock-agentcore.amazonaws.com"
                }
            }
        },
        {
            "Effect": "Allow",
            "Action": [
                "ec2:CreateLaunchTemplate"
            ],
            "Resource": [
                "arn:aws:ec2:*:*:launch-template/*"
            ],
            "Condition": {
                "Null": {
                    "aws:RequestTag/bedrock-agentcore:capacity-provider-id": "false"
                }
            }
        },
        {
            "Effect": "Allow",
            "Action": [
                "ec2:CreateLaunchTemplateVersion",
                "ec2:ModifyLaunchTemplate"
            ],
            "Resource": [
                "arn:aws:ec2:*:*:launch-template/*"
            ],
            "Condition": {
                "StringEquals": {
                    "ec2:ManagedResourceOperator": "bedrock-agentcore.amazonaws.com"
                }
            }
        },
        {
            "Effect": "Allow",
            "Action": [
                "autoscaling:CreateAutoScalingGroup"
            ],
            "Resource": "arn:*:autoscaling:*:*:autoScalingGroup:*:autoScalingGroupName/agentcore-managed-instances-*",
            "Condition": {
                "Null": {
                    "aws:RequestTag/bedrock-agentcore:capacity-provider-id": "false"
                }
            }
        },
        {
            "Effect": "Allow",
            "Action": [
                "autoscaling:UpdateAutoScalingGroup",
                "autoscaling:PutLifecycleHook",
                "autoscaling:CompleteLifecycleAction",
                "autoscaling:LaunchInstances"
            ],
            "Resource": "arn:*:autoscaling:*:*:autoScalingGroup:*:autoScalingGroupName/agentcore-managed-instances-*",
            "Condition": {
                "Null": {
                    "aws:ResourceTag/bedrock-agentcore:capacity-provider-id": "false"
                }
            }
        },
        {
            "Effect": "Allow",
            "Action": [
                "ec2:RunInstances",
                "ec2:CreateNetworkInterface",
                "ec2:CreateFleet"
            ],
            "Resource": [
                "arn:aws:ec2:*:*:subnet/*",
                "arn:aws:ec2:*:*:security-group/*"
            ]
        },
        {
            "Effect": "Allow",
            "Action": [
                "ec2:RunInstances",
                "ec2:CreateFleet"
            ],
            "Resource": [
                "arn:aws:ec2:*:*:image/*"
            ],
            "Condition": {
                "StringEquals": {
                    "ec2:Owner": "amazon"
                }
            }
        },
        {
            "Effect": "Allow",
            "Action": [
                "ec2:CreateFleet"
            ],
            "Resource": [
                "arn:aws:ec2:*:*:fleet/*"
            ]
        },
        {
            "Effect": "Allow",
            "Action": [
                "ec2:CreateFleet",
                "ec2:RunInstances"
            ],
            "Resource": [
                "arn:aws:ec2:*:*:launch-template/*"
            ],
            "Condition": {
                "Null": {
                    "aws:ResourceTag/bedrock-agentcore:capacity-provider-id": "false"
                }
            }
        },
        {
            "Effect": "Allow",
            "Action": [
                "ec2:CreateFleet",
                "ec2:RunInstances"
            ],
            "Resource": [
                "arn:aws:ec2:*:*:instance/*",
                "arn:aws:ec2:*:*:network-interface/*",
                "arn:aws:ec2:*:*:volume/*"
            ],
            "Condition": {
                "Null": {
                    "aws:RequestTag/bedrock-agentcore:capacity-provider-id": "false"
                }
            }
        },
        {
            "Effect": "Allow",
            "Action": [
                "ec2:CreateTags"
            ],
            "Resource": [
                "arn:aws:ec2:*:*:fleet/*",
                "arn:aws:ec2:*:*:instance/*",
                "arn:aws:ec2:*:*:network-interface/*",
                "arn:aws:ec2:*:*:volume/*",
                "arn:aws:ec2:*:*:launch-template/*"
            ],
            "Condition": {
                "StringEquals": {
                    "ec2:CreateAction": [
                        "CreateFleet",
                        "CreateLaunchTemplate",
                        "RunInstances",
                        "CreateVolume",
                        "CreateNetworkInterface"
                    ]
                }
            }
        },
        {
            "Effect": "Allow",
            "Action": [
                "ec2:CreateTags"
            ],
            "Resource": [
                "arn:aws:ec2:*:*:fleet/*",
                "arn:aws:ec2:*:*:instance/*",
                "arn:aws:ec2:*:*:network-interface/*",
                "arn:aws:ec2:*:*:volume/*",
                "arn:aws:ec2:*:*:launch-template/*"
            ],
            "Condition": {
                "StringEquals": {
                    "ec2:ManagedResourceOperator": "bedrock-agentcore.amazonaws.com"
                },
                "ForAllValues:StringLike": {
                    "aws:TagKeys": "bedrock-agentcore:*"
                }
            }
        },
        {
            "Effect": "Allow",
            "Action": [
                "ec2:AttachNetworkInterface"
            ],
            "Resource": [
                "arn:aws:ec2:*:*:instance/*",
                "arn:aws:ec2:*:*:network-interface/*"
            ],
            "Condition": {
                "StringEquals": {
                    "ec2:ManagedResourceOperator": "bedrock-agentcore.amazonaws.com"
                }
            }
        },
        {
            "Effect": "Allow",
            "Action": [
                "events:PutRule",
                "events:PutTargets",
                "events:RemoveTargets"
            ],
            "Resource": "arn:*:events:*:*:rule/agentcore-lifecycle-events-*",
            "Condition": {
                "StringEquals": {
                    "events:ManagedBy": "bedrock-agentcore.amazonaws.com"
                }
            }
        },
        {
            "Effect": "Allow",
            "Action": [
                "iam:CreateServiceLinkedRole"
            ],
            "Resource": [
                "arn:aws:iam::*:role/aws-service-role/autoscaling.amazonaws.com/AWSServiceRoleForAutoScaling"
            ]
        },
        {
            "Effect": "Allow",
            "Action": [
                "iam:PassRole"
            ],
            "Resource": [
                "arn:aws:iam::*:role/AmazonBedrockAgentCoreCapacityProviderDefaultInstanceRole*",
                "arn:aws:iam::*:role/service-role/AmazonBedrockAgentCoreCapacityProviderDefaultInstanceRole*"
            ],
            "Condition": {
                "StringLike": {
                    "iam:PassedToService": "ec2.*"
                }
            }
        }
    ]
}


def _token() -> str:
    """A client token inside the model's 33-256 character bound."""
    return uuid.uuid4().hex + uuid.uuid4().hex[:8]


def _provider_name(ctx) -> str:
    return ctx.unique_name("sim2real_cpidem_").replace("-", "_")[:48]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _drop(undo, *gone_codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _operator_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-cpop-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="operator", PolicyDocument=json.dumps(_OPERATOR_POLICY))
    ctx.on_cleanup(
        _drop(lambda: iam.delete_role_policy(RoleName=name, PolicyName="operator"), "NoSuchEntity")
    )
    return arn


def _wait_gone(ctx, bac, cp_id: str) -> tuple[str, str]:
    """Poll GetCapacityProvider until it refuses; returns that refusal."""
    deadline = time.monotonic() + min(600.0, max(30.0, (ctx.time_left() or 600.0) - 30.0))
    while True:
        try:
            last = bac.get_capacity_provider(capacityProviderId=cp_id)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError(f"capacity provider still readable, status {last['status']!r}")
        time.sleep(2)


def _delete_and_wait(ctx, bac, cp_id: str) -> None:
    """Delete the provider, then wait until reads refuse it so its role outlives it."""
    _drop(lambda: bac.delete_capacity_provider(capacityProviderId=cp_id), "ResourceNotFoundException")()
    deadline = time.monotonic() + min(600.0, max(30.0, (ctx.time_left() or 600.0) - 30.0))
    while True:
        try:
            status = bac.get_capacity_provider(capacityProviderId=cp_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"capacity provider still present in status {status!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteCapacityProvider sent twice with one client token answers the second call as the first,
    and once the provider is gone a delete under a fresh token is refused as not found.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_DeleteCapacityProvider.html
    """
    bac = ctx.client("bedrock-agentcore-control")
    net = ctx.network()
    role_arn = _operator_role(ctx)
    name = _provider_name(ctx)
    compute = {
        "ec2Configuration": {
            "launchTemplateSource": {
                "launchParameters": {
                    "operatingSystem": "LINUX_X86_64",
                    "instanceRequirements": {"allowedInstanceTypes": ["m5.large"]},
                }
            },
            "vpcConfiguration": {"subnets": net.subnet_ids[:1], "securityGroups": [net.security_group_id]},
        }
    }

    created = None
    for attempt in range(8):
        try:
            created = bac.create_capacity_provider(
                name=name,
                permissionsConfiguration={"capacityProviderOperatorRoleArn": role_arn},
                computeConfiguration=compute,
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A freshly created role is refused until IAM propagates it.
            if exc.response["Error"]["Code"] not in ("ValidationException", "AccessDeniedException") or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    cp_id = created["capacityProviderId"]
    ctx.on_cleanup(lambda: _delete_and_wait(ctx, bac, cp_id))

    deadline = time.monotonic() + 480
    while True:
        cp = bac.get_capacity_provider(capacityProviderId=cp_id)
        if cp["status"] != "CREATING" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert cp["status"] == "READY", f"capacity provider settled in {cp['status']!r}, expected 'READY'"

    token = _token()
    first = bac.delete_capacity_provider(capacityProviderId=cp_id, clientToken=token)
    second = bac.delete_capacity_provider(capacityProviderId=cp_id, clientToken=token)
    assert first["capacityProviderId"] == cp_id, "the first delete named a different capacity provider"
    assert first["status"] in ("DELETING", "DELETED"), f"first delete reported status {first['status']!r}"
    assert (second["capacityProviderId"], second["status"]) == (first["capacityProviderId"], first["status"]), (
        f"repeating the delete with its token answered status {second['status']!r}, "
        f"the first answered {first['status']!r}"
    )

    code, message = _wait_gone(ctx, bac, cp_id)
    assert (code, message.rpartition(" ")) == (
        "ResourceNotFoundException", ("No capacity provider found with id", " ", cp_id)
    ), (
        f"read of the deleted provider answered {code!r} {message!r}"
    )

    replay = bac.delete_capacity_provider(capacityProviderId=cp_id, clientToken=token)
    assert (replay["capacityProviderId"], replay["status"]) == (first["capacityProviderId"], first["status"]), (
        f"repeating the delete after the provider was gone answered status {replay['status']!r}, "
        f"the first answered {first['status']!r}"
    )

    code, message = _refusal(lambda: bac.delete_capacity_provider(capacityProviderId=cp_id, clientToken=_token()))
    assert (code, message.rpartition(" ")) == (
        "ResourceNotFoundException", ("No capacity provider found with id", " ", cp_id)
    ), f"a delete under a new token of the gone provider answered {code!r} {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
