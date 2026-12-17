"""express-create-task-definition-with-primary-container-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "express-create-task-definition-with-primary-container-rejected"
GROUP = "express-gateway"
SERVICES = ["ecs"]

_AL2023 = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_ECS_TAG = [{"key": "sim2real", "value": CHECK}]
_EC2_TAG = [{"Key": "sim2real", "Value": CHECK}]
_MANAGED = {"StringEquals": {"aws:ResourceTag/AmazonECSManaged": "true"}}
_TAGGED_REQUEST = {"StringEquals": {"aws:RequestTag/AmazonECSManaged": "true"}}
# What ECS needs to stand up and remove the load balancer, groups, alarms and scaling of the service.
_INFRA_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": "iam:CreateServiceLinkedRole", "Resource": "*",
         "Condition": {"StringEquals": {"iam:AWSServiceName": [
             "ecs.application-autoscaling.amazonaws.com", "elasticloadbalancing.amazonaws.com"]}}},
        {"Effect": "Allow", "Action": [
            "elasticloadbalancing:CreateListener", "elasticloadbalancing:CreateLoadBalancer",
            "elasticloadbalancing:CreateRule", "elasticloadbalancing:CreateTargetGroup",
            "elasticloadbalancing:ModifyListener", "elasticloadbalancing:ModifyRule",
            "elasticloadbalancing:AddListenerCertificates", "elasticloadbalancing:RemoveListenerCertificates",
            "elasticloadbalancing:RegisterTargets", "elasticloadbalancing:DeregisterTargets",
            "elasticloadbalancing:DeleteTargetGroup", "elasticloadbalancing:DeleteLoadBalancer",
            "elasticloadbalancing:DeleteRule", "elasticloadbalancing:DeleteListener"],
         "Resource": "*", "Condition": _MANAGED},
        {"Effect": "Allow", "Action": "elasticloadbalancing:AddTags", "Resource": "*",
         "Condition": {"StringEquals": {"elasticloadbalancing:CreateAction": [
             "CreateLoadBalancer", "CreateListener", "CreateRule", "CreateTargetGroup"]}}},
        {"Effect": "Allow", "Action": "ec2:CreateSecurityGroup", "Resource": "arn:aws:ec2:*:*:vpc/*"},
        {"Effect": "Allow", "Action": [
            "ec2:CreateSecurityGroup", "ec2:AuthorizeSecurityGroupEgress", "ec2:AuthorizeSecurityGroupIngress"],
         "Resource": ["arn:aws:ec2:*:*:security-group/*", "arn:aws:ec2:*:*:security-group-rule/*"],
         "Condition": _TAGGED_REQUEST},
        {"Effect": "Allow", "Action": [
            "ec2:AuthorizeSecurityGroupEgress", "ec2:AuthorizeSecurityGroupIngress", "ec2:DeleteSecurityGroup",
            "ec2:RevokeSecurityGroupEgress", "ec2:RevokeSecurityGroupIngress"],
         "Resource": "arn:aws:ec2:*:*:security-group/*", "Condition": _MANAGED},
        {"Effect": "Allow", "Action": "ec2:CreateTags",
         "Resource": ["arn:aws:ec2:*:*:security-group/*", "arn:aws:ec2:*:*:security-group-rule/*"],
         "Condition": {"StringEquals": {"ec2:CreateAction": [
             "CreateSecurityGroup", "AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress"]}}},
        {"Effect": "Allow", "Action": [
            "acm:RequestCertificate", "acm:AddTagsToCertificate", "acm:DeleteCertificate", "acm:DescribeCertificate"],
         "Resource": "*", "Condition": _MANAGED},
        {"Effect": "Allow", "Action": [
            "application-autoscaling:RegisterScalableTarget", "application-autoscaling:TagResource",
            "application-autoscaling:DeregisterScalableTarget"], "Resource": "*", "Condition": _MANAGED},
        {"Effect": "Allow", "Action": [
            "application-autoscaling:PutScalingPolicy", "application-autoscaling:DeleteScalingPolicy"],
         "Resource": "*",
         "Condition": {"StringEquals": {"application-autoscaling:service-namespace": "ecs"}}},
        {"Effect": "Allow", "Action": ["cloudwatch:PutMetricAlarm", "cloudwatch:TagResource"],
         "Resource": "*", "Condition": _TAGGED_REQUEST},
        {"Effect": "Allow", "Action": ["cloudwatch:DeleteAlarms", "cloudwatch:DescribeAlarms"],
         "Resource": "*", "Condition": _MANAGED},
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:TagResource"], "Resource": "*",
         "Condition": _TAGGED_REQUEST},
        {"Effect": "Allow", "Action": [
            "application-autoscaling:DescribeScalableTargets", "application-autoscaling:DescribeScalingPolicies",
            "application-autoscaling:DescribeScalingActivities",
            "elasticloadbalancing:DescribeLoadBalancers", "elasticloadbalancing:DescribeTargetGroups",
            "elasticloadbalancing:DescribeTargetHealth", "elasticloadbalancing:DescribeListeners",
            "elasticloadbalancing:DescribeRules", "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets",
            "ec2:DescribeRouteTables", "ec2:DescribeVpcs", "logs:DescribeLogGroups"], "Resource": "*"},
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; raise naming ``what`` and the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _assumable(fn):
    """``fn()``'s result or its ClientError, retried while a new role is not yet assumable by ECS."""
    for attempt in range(9):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "AccessDeniedException" or not err["Message"].startswith("Access denied: Cannot assume role"):
                return exc
            if attempt == 8:
                raise
            time.sleep(2 ** min(attempt, 4))
    raise AssertionError("unreachable")


def _private_subnets(ctx, ec2) -> tuple:
    """A VPC with two subnets in two zones and no internet gateway, so the load balancer is internal."""
    vpc = ec2.create_vpc(
        CidrBlock="10.71.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _EC2_TAG + [
            {"Key": "Name", "Value": ctx.unique_name("sim2real-express-vpc-")}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"an Express service needs two zones; the region offers {zones!r}"
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.71.{i}.0/24", AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": _EC2_TAG}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
        subnets.append(sid)
    return vpc, subnets


def _infra_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-express-infra-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="express-infrastructure", PolicyDocument=json.dumps(_INFRA_POLICY))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="express-infrastructure"), "NoSuchEntity"))
    return arn


def _drop_task_definition(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


def _drop_express(ecs, ec2, elbv2, cluster: str, name: str, vpc: str) -> None:
    """Delete the named Express service if it exists, then wait until its load balancer, interfaces and
    groups leave the VPC, so its role and subnets outlive the deprovisioning."""
    arns = [a for page in ecs.get_paginator("list_services").paginate(cluster=cluster)
            for a in page["serviceArns"] if a.endswith(f"/{name}")]
    if not arns:
        return
    arn = arns[0]
    try:
        ecs.delete_express_gateway_service(serviceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ServiceNotFoundException", "ServiceNotActiveException"):
            raise

    def status():
        try:
            return ecs.describe_express_gateway_service(serviceArn=arn)["service"]["status"]["statusCode"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ServiceNotFoundException":
                return "INACTIVE"
            raise

    _wait_for(status, lambda s: s == "INACTIVE", "Express service INACTIVE", 600)

    def leftovers():
        lbs = [lb["LoadBalancerArn"] for page in elbv2.get_paginator("describe_load_balancers").paginate()
               for lb in page["LoadBalancers"] if lb.get("VpcId") == vpc]
        enis = ec2.describe_network_interfaces(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["NetworkInterfaces"]
        groups = [g["GroupId"] for g in ec2.describe_security_groups(
            Filters=[{"Name": "vpc-id", "Values": [vpc]}])["SecurityGroups"] if g["GroupName"] != "default"]
        return lbs, [e["NetworkInterfaceId"] for e in enis], groups

    _wait_for(leftovers, lambda got: not any(got), "the VPC emptied of load balancers, interfaces and groups", 600)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateExpressGatewayService refuses taskDefinitionArn together with primaryContainer and creates
    no service, while the same request with taskDefinitionArn alone creates it.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_CreateExpressGatewayService.html
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    elbv2 = ctx.client("elbv2")

    vpc, subnets = _private_subnets(ctx, ec2)
    infra_arn = _infra_role(ctx, iam)

    cluster = ctx.unique_name("sim2real-express-cl-")
    ecs.create_cluster(clusterName=cluster, capacityProviders=["FARGATE"], tags=_ECS_TAG)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    td_arn = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-express-td-"),
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        containerDefinitions=[{
            "name": "Main", "image": _AL2023, "essential": True,
            "command": ["python3", "-m", "http.server", "80"],
            "portMappings": [{"containerPort": 80, "protocol": "tcp", "name": "main-80"}],
        }],
        tags=_ECS_TAG,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(_teardown(lambda: _drop_task_definition(ecs, td_arn), "ClientException"))

    name = ctx.unique_name("sim2real-express-svc-")
    request = {
        "cluster": cluster,
        "serviceName": name,
        "infrastructureRoleArn": infra_arn,
        "taskDefinitionArn": td_arn,
        "networkConfiguration": {"subnets": subnets},
        "scalingTarget": {"minTaskCount": 0, "maxTaskCount": 1},
        "tags": _ECS_TAG,
    }

    ctx.on_cleanup(lambda: _drop_express(ecs, ec2, elbv2, cluster, name, vpc))
    refused = _assumable(lambda: ecs.create_express_gateway_service(
        **request, primaryContainer={"image": _AL2023, "containerPort": 80}))
    assert isinstance(refused, ClientError), f"taskDefinitionArn with primaryContainer was accepted: {refused!r}"
    code, message = refused.response["Error"]["Code"], refused.response["Error"]["Message"]
    assert (code, message) == (
        "InvalidParameterException",
        "primaryContainer, executionRoleArn, taskRoleArn, cpu, memory, and cpuArchitecture cannot be specified "
        "when taskDefinitionArn is provided.",
    ), (
        f"taskDefinitionArn with primaryContainer gave {code!r}: {message!r}"
    )
    listed = [arn for page in ecs.get_paginator("list_services").paginate(cluster=cluster) for arn in page["serviceArns"]]
    assert not [a for a in listed if a.endswith(f"/{name}")], f"the refused request left a service: {listed!r}"

    created = _assumable(lambda: ecs.create_express_gateway_service(**request))
    if isinstance(created, ClientError):
        raise created
    service_arn = _wait_for(
        lambda: [a for page in ecs.get_paginator("list_services").paginate(cluster=cluster)
                 for a in page["serviceArns"] if a.endswith(f"/{name}")],
        bool,
        "the created service listed in its cluster",
        60,
    )[0]

    active = _wait_for(
        lambda: ecs.describe_express_gateway_service(serviceArn=service_arn)["service"],
        lambda s: s["status"]["statusCode"] == "ACTIVE",
        "Express service ACTIVE",
        600,
    )
    assert active["serviceName"] == name, f"the created service is named {active['serviceName']!r}, expected {name!r}"
    configured = [c.get("taskDefinitionArn") for c in active.get("activeConfigurations", [])]
    assert configured == [td_arn], f"the active configuration runs {configured!r}, expected the given task definition"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
