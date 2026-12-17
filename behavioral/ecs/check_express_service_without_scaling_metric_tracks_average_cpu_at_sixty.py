"""express-service-without-scaling-metric-tracks-average-cpu-at-sixty."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "express-service-without-scaling-metric-tracks-average-cpu-at-sixty"
GROUP = "express-gateway"
SERVICES = ["application-autoscaling", "ecs"]

# AWS-published Amazon Linux 2023 image index, pinned by digest; no task is started.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_EXEC_POLICY = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
_DIMENSION = "ecs:service:DesiredCount"
_TAGGED = {"aws:ResourceTag/AmazonECSManaged": "true"}
_ON_CREATE = {"aws:RequestTag/AmazonECSManaged": "true"}
# What an Express service's infrastructure role needs for its load balancer, scaling and alarms.
_INFRA_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": "iam:CreateServiceLinkedRole",
            "Resource": "*",
            "Condition": {
                "StringEquals": {
                    "iam:AWSServiceName": [
                        "ecs.application-autoscaling.amazonaws.com",
                        "elasticloadbalancing.amazonaws.com",
                    ]
                }
            },
        },
        {
            "Effect": "Allow",
            "Action": [
                "elasticloadbalancing:CreateLoadBalancer",
                "elasticloadbalancing:CreateListener",
                "elasticloadbalancing:CreateRule",
                "elasticloadbalancing:CreateTargetGroup",
                "elasticloadbalancing:ModifyLoadBalancerAttributes",
                "elasticloadbalancing:ModifyListener",
                "elasticloadbalancing:ModifyRule",
                "elasticloadbalancing:ModifyTargetGroupAttributes",
                "elasticloadbalancing:SetRulePriorities",
                "elasticloadbalancing:AddListenerCertificates",
                "elasticloadbalancing:RemoveListenerCertificates",
                "elasticloadbalancing:RegisterTargets",
                "elasticloadbalancing:DeregisterTargets",
                "elasticloadbalancing:DeleteLoadBalancer",
                "elasticloadbalancing:DeleteListener",
                "elasticloadbalancing:DeleteRule",
                "elasticloadbalancing:DeleteTargetGroup",
            ],
            "Resource": [
                "arn:aws:elasticloadbalancing:*:*:loadbalancer/app/*/*",
                "arn:aws:elasticloadbalancing:*:*:listener/app/*/*/*",
                "arn:aws:elasticloadbalancing:*:*:listener-rule/app/*/*/*/*",
                "arn:aws:elasticloadbalancing:*:*:targetgroup/*/*",
            ],
            "Condition": {"StringEquals": _TAGGED},
        },
        {
            "Effect": "Allow",
            "Action": "elasticloadbalancing:AddTags",
            "Resource": "arn:aws:elasticloadbalancing:*:*:*",
            "Condition": {
                "StringEquals": {
                    "elasticloadbalancing:CreateAction": [
                        "CreateLoadBalancer", "CreateListener", "CreateRule", "CreateTargetGroup",
                    ]
                }
            },
        },
        {"Effect": "Allow", "Action": "ec2:CreateSecurityGroup", "Resource": "arn:aws:ec2:*:*:vpc/*"},
        {
            "Effect": "Allow",
            "Action": ["ec2:CreateSecurityGroup", "ec2:AuthorizeSecurityGroupIngress", "ec2:AuthorizeSecurityGroupEgress"],
            "Resource": ["arn:aws:ec2:*:*:security-group/*", "arn:aws:ec2:*:*:security-group-rule/*"],
            "Condition": {"StringEquals": _ON_CREATE},
        },
        {
            "Effect": "Allow",
            "Action": [
                "ec2:AuthorizeSecurityGroupIngress",
                "ec2:AuthorizeSecurityGroupEgress",
                "ec2:RevokeSecurityGroupIngress",
                "ec2:RevokeSecurityGroupEgress",
                "ec2:DeleteSecurityGroup",
            ],
            "Resource": ["arn:aws:ec2:*:*:security-group/*", "arn:aws:ec2:*:*:vpc/*"],
            "Condition": {"StringEquals": _TAGGED},
        },
        {
            "Effect": "Allow",
            "Action": "ec2:CreateTags",
            "Resource": ["arn:aws:ec2:*:*:security-group/*", "arn:aws:ec2:*:*:security-group-rule/*"],
            "Condition": {
                "StringEquals": {
                    "ec2:CreateAction": [
                        "CreateSecurityGroup", "AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress",
                    ]
                }
            },
        },
        {
            "Effect": "Allow",
            "Action": ["acm:RequestCertificate", "acm:AddTagsToCertificate"],
            "Resource": "arn:aws:acm:*:*:certificate/*",
            "Condition": {"StringEquals": _ON_CREATE},
        },
        {
            "Effect": "Allow",
            "Action": ["acm:DeleteCertificate", "acm:AddTagsToCertificate"],
            "Resource": "arn:aws:acm:*:*:certificate/*",
            "Condition": {"StringEquals": _TAGGED},
        },
        {
            "Effect": "Allow",
            "Action": [
                "application-autoscaling:RegisterScalableTarget",
                "application-autoscaling:DeregisterScalableTarget",
                "application-autoscaling:TagResource",
            ],
            "Resource": "arn:aws:application-autoscaling:*:*:scalable-target/*",
            "Condition": {"StringEquals": _TAGGED},
        },
        {
            "Effect": "Allow",
            "Action": ["application-autoscaling:PutScalingPolicy", "application-autoscaling:DeleteScalingPolicy"],
            "Resource": "*",
            "Condition": {"StringEquals": {"application-autoscaling:service-namespace": "ecs"}},
        },
        {
            "Effect": "Allow",
            "Action": ["cloudwatch:PutMetricAlarm", "cloudwatch:TagResource"],
            "Resource": "arn:aws:cloudwatch:*:*:alarm:*",
            "Condition": {"StringEquals": _ON_CREATE},
        },
        {
            "Effect": "Allow",
            "Action": ["cloudwatch:PutMetricAlarm", "cloudwatch:DeleteAlarms"],
            "Resource": "arn:aws:cloudwatch:*:*:alarm:*",
            "Condition": {"StringEquals": _TAGGED},
        },
        {
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:TagResource"],
            "Resource": "arn:aws:logs:*:*:log-group:*",
            "Condition": {"StringEquals": _ON_CREATE},
        },
        {
            "Effect": "Allow",
            "Action": [
                "acm:DescribeCertificate",
                "application-autoscaling:DescribeScalableTargets",
                "application-autoscaling:DescribeScalingPolicies",
                "application-autoscaling:DescribeScalingActivities",
                "cloudwatch:DescribeAlarms",
                "logs:DescribeLogGroups",
                "elasticloadbalancing:DescribeLoadBalancers",
                "elasticloadbalancing:DescribeListeners",
                "elasticloadbalancing:DescribeRules",
                "elasticloadbalancing:DescribeTargetGroups",
                "elasticloadbalancing:DescribeTargetHealth",
                "ec2:DescribeSecurityGroups",
                "ec2:DescribeSubnets",
                "ec2:DescribeRouteTables",
                "ec2:DescribeVpcs",
            ],
            "Resource": "*",
        },
    ],
}


def _wait_for(read, done, *, what, budget_s):
    """Poll ``read()`` with backoff until ``done(value)``; raise naming the last value on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _budget(ctx, cap):
    left = ctx.time_left()
    return cap if left is None else max(30.0, min(cap, left - 60.0))


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _role(ctx, iam, label, trust_service):
    name = ctx.unique_name(f"sim2real-ecsxs-{label}-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": trust_service}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return name, arn


def _private_network(ctx, ec2):
    """A VPC of two subnets in two zones with no route out, so the load balancer is internal."""
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"an Express service needs two zones; the region offers {zones!r}"
    spec = [{"ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": CHECK},
                                                {"Key": "Name", "Value": ctx.unique_name("sim2real-ecsxs-")}]}]
    vpc = ec2.create_vpc(CidrBlock="10.73.0.0/16", TagSpecifications=spec)["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(
            VpcId=vpc,
            CidrBlock=f"10.73.{i + 1}.0/24",
            AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
        subnets.append(sid)
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-ecsxs-tasks-"),
        Description="sim2real express service tasks",
        VpcId=vpc,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg), "InvalidGroup.NotFound"))
    return vpc, subnets, sg


def _vpc_leftovers(ec2, elbv2, vpc):
    """Load balancers and ECS-managed security groups still in the VPC."""
    lbs = [
        lb["LoadBalancerArn"]
        for page in elbv2.get_paginator("describe_load_balancers").paginate()
        for lb in page["LoadBalancers"]
        if lb.get("VpcId") == vpc
    ]
    groups = [
        g["GroupId"]
        for g in ec2.describe_security_groups(
            Filters=[{"Name": "vpc-id", "Values": [vpc]}, {"Name": "tag:AmazonECSManaged", "Values": ["true"]}]
        )["SecurityGroups"]
    ]
    enis = [
        n["NetworkInterfaceId"]
        for n in ec2.describe_network_interfaces(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["NetworkInterfaces"]
    ]
    return lbs + groups + enis


def _express_state(ecs, arn):
    try:
        return ecs.describe_express_gateway_service(serviceArn=arn)["service"]["status"]["statusCode"]
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _retire(ctx, ecs, arn):
    """Delete the Express service and wait until it reads INACTIVE or not found."""
    try:
        ecs.delete_express_gateway_service(serviceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ServiceNotActiveException":
            raise
    _wait_for(lambda: _express_state(ecs, arn), lambda s: s in ("INACTIVE", "GONE"),
              what="the Express service to be deleted", budget_s=_budget(ctx, 300.0))


def _drain_vpc(ctx, ec2, elbv2, vpc):
    """Wait until the shared load balancer, groups and interfaces ECS ran in the VPC are gone."""
    _wait_for(lambda: _vpc_leftovers(ec2, elbv2, vpc), lambda left: left == [],
              what="the Express services' load balancer, groups and interfaces to leave the VPC",
              budget_s=_budget(ctx, 780.0))


def _reap_log_groups(logs, holder):
    """Delete every log group the Express services were given."""
    for name in holder:
        _teardown(lambda n=name: logs.delete_log_group(logGroupName=n), "ResourceNotFoundException")()


def _retire_families(ecs, holder):
    """Deregister and delete the task definitions the Express services registered."""
    for arn in holder:
        _teardown(lambda a=arn: ecs.deregister_task_definition(taskDefinition=a), "ClientException")()
        ecs.delete_task_definitions(taskDefinitions=[arn])


def _create_express(ctx, ecs, **kwargs):
    """CreateExpressGatewayService, retried only while the new roles reach ECS."""
    deadline = time.monotonic() + _budget(ctx, 120.0)
    pause = 2.0
    for _ in range(10):
        try:
            return ecs.create_express_gateway_service(**kwargs)["service"]
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] in ("AccessDeniedException", "InvalidParameterException", "ClientException") and (
                "role" in err.get("Message", "").lower()
            )
            if not propagating or time.monotonic() + pause > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError("CreateExpressGatewayService kept refusing the new roles after 10 attempts")


def _scaling(aas, cluster_name, service_name):
    rid = f"service/{cluster_name}/{service_name}"
    targets = aas.describe_scalable_targets(ServiceNamespace="ecs", ResourceIds=[rid], ScalableDimension=_DIMENSION)
    policies = aas.describe_scaling_policies(ServiceNamespace="ecs", ResourceId=rid, ScalableDimension=_DIMENSION)
    return (
        [(t["MinCapacity"], t["MaxCapacity"]) for t in targets["ScalableTargets"]],
        [
            (
                p["PolicyType"],
                p["TargetTrackingScalingPolicyConfiguration"]["PredefinedMetricSpecification"]["PredefinedMetricType"],
                p["TargetTrackingScalingPolicyConfiguration"]["TargetValue"],
            )
            for p in policies["ScalingPolicies"]
        ],
    )


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "plane:control",
    "depends:aws-managed-policy:AmazonECSTaskExecutionRolePolicy",
)
def run(ctx) -> None:
    """An Express service given no scaling metric gets an Application Auto Scaling target-tracking
    policy on average CPU at 60; a twin that names average memory at 75 gets exactly that instead.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/express-service-work.html
    """
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    logs = ctx.client("logs")
    aas = ctx.client("application-autoscaling")

    infra_name, infra_arn = _role(ctx, iam, "infra", "ecs.amazonaws.com")
    iam.put_role_policy(RoleName=infra_name, PolicyName="express-infrastructure", PolicyDocument=json.dumps(_INFRA_POLICY))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=infra_name, PolicyName="express-infrastructure"),
                             "NoSuchEntity"))
    exec_name, exec_arn = _role(ctx, iam, "exec", "ecs-tasks.amazonaws.com")
    iam.attach_role_policy(RoleName=exec_name, PolicyArn=_EXEC_POLICY)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=exec_name, PolicyArn=_EXEC_POLICY), "NoSuchEntity"))

    vpc, subnets, sg = _private_network(ctx, ec2)

    cluster_name = ctx.unique_name("sim2real-ecsxs-")
    ecs.create_cluster(clusterName=cluster_name, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster_name), "ClusterNotFoundException"))

    families, log_groups = [], []
    ctx.on_cleanup(lambda: _retire_families(ecs, families))
    ctx.on_cleanup(lambda: _reap_log_groups(logs, log_groups))

    # Zero minimum tasks: the services run nothing, so the private network needs no image route.
    plans = {
        "default": {"minTaskCount": 0, "maxTaskCount": 2},
        "memory": {"minTaskCount": 0, "maxTaskCount": 2, "autoScalingMetric": "AVERAGE_MEMORY",
                   "autoScalingTargetValue": 75},
    }
    ctx.on_cleanup(lambda: _drain_vpc(ctx, ec2, elbv2, vpc), holds_earlier=True)
    services = {}
    for label, scaling in plans.items():
        name = ctx.unique_name(f"sim2real-ecsxs-{label}-")
        created = _create_express(
            ctx,
            ecs,
            cluster=cluster_name,
            serviceName=name,
            infrastructureRoleArn=infra_arn,
            executionRoleArn=exec_arn,
            primaryContainer={"image": _IMAGE, "containerPort": 8080, "command": ["sleep", "infinity"]},
            networkConfiguration={"subnets": subnets, "securityGroups": [sg]},
            scalingTarget=scaling,
            tags=[{"key": "sim2real", "value": CHECK}],
        )
        arn = created["serviceArn"]
        ctx.on_cleanup(lambda a=arn: _retire(ctx, ecs, a))
        services[label] = (name, arn)

    budget = _budget(ctx, 600.0)
    for label, (name, arn) in services.items():
        svc = _wait_for(
            lambda a=arn: ecs.describe_express_gateway_service(serviceArn=a)["service"],
            lambda s: s["status"]["statusCode"] == "ACTIVE" and s.get("activeConfigurations"),
            what=f"the {label} Express service to be ACTIVE with a configuration",
            budget_s=budget,
        )
        config = svc["activeConfigurations"][0]
        families.append(config["taskDefinitionArn"])
        group = ((config.get("primaryContainer") or {}).get("awsLogsConfiguration") or {}).get("logGroup")
        if group:
            log_groups.append(group)

    default_cfg = ecs.describe_express_gateway_service(serviceArn=services["default"][1])["service"]
    scaling = default_cfg["activeConfigurations"][0]["scalingTarget"]
    want = {"minTaskCount": 0, "maxTaskCount": 2, "autoScalingMetric": "AVERAGE_CPU", "autoScalingTargetValue": 60}
    assert scaling == want, f"the Express service given no metric reports scalingTarget {scaling!r}, expected {want!r}"

    expected = {
        "default": ([(0, 2)], [("TargetTrackingScaling", "ECSServiceAverageCPUUtilization", 60.0)]),
        "memory": ([(0, 2)], [("TargetTrackingScaling", "ECSServiceAverageMemoryUtilization", 75.0)]),
    }
    for label, (name, _arn) in services.items():
        seen = _wait_for(
            lambda n=name: _scaling(aas, cluster_name, n),
            lambda got, w=expected[label]: got == w,
            what=f"Application Auto Scaling to hold the {label} service's target and policy",
            budget_s=_budget(ctx, 300.0),
        )
        assert seen == expected[label], f"{label}: scaling is {seen!r}, expected {expected[label]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
