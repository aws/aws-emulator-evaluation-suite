"""express-service-task-definition-without-main-container-rejected."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "express-service-task-definition-without-main-container-rejected"
GROUP = "express-gateway"
SERVICES = ["ecs"]

# AWS-published Amazon Linux 2023 image, pinned by digest.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_REFUSAL = ("InvalidParameterException", "Task definition must have a container named Main")
_TD_ARN = re.compile(r"^arn:aws[a-z-]*:ecs:[a-z0-9-]+:\d{12}:task-definition/[A-Za-z0-9_-]+:\d+$")
_SVC_ARN = re.compile(r"^arn:aws[a-z-]*:ecs:[a-z0-9-]+:\d{12}:service/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+$")
_ROLE_ARN = re.compile(r"^arn:aws[a-z-]*:iam::\d{12}:role/[\w+=,.@-]+$")
_OWN_TAGS = [{"key": "sim2real", "value": CHECK}]
_EC2_TAGS = [{"Key": "sim2real", "Value": CHECK}]

_ECS_OWNED = {"StringEquals": {"aws:ResourceTag/AmazonECSManaged": "true"}}
_ECS_TAGGING = {"StringEquals": {"aws:RequestTag/AmazonECSManaged": "true"}}
_LB_ACTIONS = [
    "CreateLoadBalancer", "DeleteLoadBalancer", "CreateListener", "DeleteListener", "ModifyListener",
    "CreateRule", "DeleteRule", "ModifyRule", "CreateTargetGroup", "DeleteTargetGroup",
    "RegisterTargets", "DeregisterTargets", "AddListenerCertificates", "RemoveListenerCertificates",
]
_SG_WRITES = ["AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress"]
_SG_CLEANUP = ["RevokeSecurityGroupIngress", "RevokeSecurityGroupEgress", "DeleteSecurityGroup"]
_READS = [
    "elasticloadbalancing:DescribeLoadBalancers", "elasticloadbalancing:DescribeListeners",
    "elasticloadbalancing:DescribeRules", "elasticloadbalancing:DescribeTargetGroups",
    "elasticloadbalancing:DescribeTargetHealth", "ec2:DescribeVpcs", "ec2:DescribeSubnets",
    "ec2:DescribeRouteTables", "ec2:DescribeSecurityGroups", "logs:DescribeLogGroups",
    "application-autoscaling:DescribeScalableTargets", "application-autoscaling:DescribeScalingPolicies",
    "application-autoscaling:DescribeScalingActivities",
]


def _infrastructure_policy() -> dict:
    """Inline grants ECS uses to provision and remove the load balancer, groups, alarms and scaling."""
    sg_arns = ["arn:aws:ec2:*:*:security-group/*", "arn:aws:ec2:*:*:security-group-rule/*"]
    statements = [
        {"Effect": "Allow", "Action": _READS, "Resource": "*"},
        {"Effect": "Allow", "Action": [f"elasticloadbalancing:{a}" for a in _LB_ACTIONS],
         "Resource": "*", "Condition": _ECS_OWNED},
        {"Effect": "Allow", "Action": "elasticloadbalancing:AddTags", "Resource": "*",
         "Condition": {"StringEquals": {"elasticloadbalancing:CreateAction": [
             "CreateLoadBalancer", "CreateListener", "CreateRule", "CreateTargetGroup"]}}},
        {"Effect": "Allow", "Action": "ec2:CreateSecurityGroup", "Resource": "arn:aws:ec2:*:*:vpc/*"},
        {"Effect": "Allow", "Action": [f"ec2:{a}" for a in ["CreateSecurityGroup", *_SG_WRITES]],
         "Resource": sg_arns, "Condition": _ECS_TAGGING},
        {"Effect": "Allow", "Action": [f"ec2:{a}" for a in [*_SG_WRITES, *_SG_CLEANUP]],
         "Resource": "arn:aws:ec2:*:*:security-group/*", "Condition": _ECS_OWNED},
        {"Effect": "Allow", "Action": "ec2:CreateTags", "Resource": sg_arns,
         "Condition": {"StringEquals": {"ec2:CreateAction": ["CreateSecurityGroup", *_SG_WRITES]}}},
        {"Effect": "Allow", "Action": [f"acm:{a}" for a in [
            "RequestCertificate", "DescribeCertificate", "AddTagsToCertificate", "DeleteCertificate"]],
         "Resource": "*", "Condition": _ECS_OWNED},
        {"Effect": "Allow", "Action": [f"application-autoscaling:{a}" for a in [
            "RegisterScalableTarget", "DeregisterScalableTarget", "TagResource"]],
         "Resource": "*", "Condition": _ECS_OWNED},
        {"Effect": "Allow", "Action": [
            "application-autoscaling:PutScalingPolicy", "application-autoscaling:DeleteScalingPolicy"],
         "Resource": "*",
         "Condition": {"StringEquals": {"application-autoscaling:service-namespace": "ecs"}}},
        {"Effect": "Allow", "Action": ["cloudwatch:PutMetricAlarm", "cloudwatch:TagResource",
                                       "logs:CreateLogGroup", "logs:TagResource"],
         "Resource": "*", "Condition": _ECS_TAGGING},
        {"Effect": "Allow", "Action": ["cloudwatch:DescribeAlarms", "cloudwatch:DeleteAlarms"],
         "Resource": "*", "Condition": _ECS_OWNED},
        {"Effect": "Allow", "Action": "iam:CreateServiceLinkedRole", "Resource": "*",
         "Condition": {"StringEquals": {"iam:AWSServiceName": [
             "elasticloadbalancing.amazonaws.com", "ecs.application-autoscaling.amazonaws.com"]}}},
    ]
    return {"Version": "2012-10-17", "Statement": statements}


def _teardown(undo, *not_found: str, hold: dict | None = None):
    """Run ``undo()``; only the resource's own not-found codes count as already gone.

    With ``hold``, refuse to run while the service still holds what ``undo`` would remove.
    """

    def run_undo() -> None:
        if hold is not None and hold.get("service") is not None:
            raise AssertionError(f"left in place: the service is still {hold['service']}")
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, ok, what: str, budget_s: float):
    """Poll ``read()`` until ``ok`` holds for its value; raise with the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if ok(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached within {budget_s:.0f}s, last read {got!r}")
        time.sleep(2)


def _create(ecs, request: dict):
    """CreateExpressGatewayService's response or its ClientError, waiting out a fresh role's trust."""
    for attempt in range(8):
        try:
            return ecs.create_express_gateway_service(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "AccessDeniedException" and "Cannot assume role" in err["Message"]
            if not propagating or attempt == 7:
                return exc
            time.sleep(min(2 ** attempt, 16))
    raise AssertionError("role retry loop ended without an answer")


def _services_named(ecs, cluster: str, name: str) -> list:
    pages = ecs.get_paginator("list_services").paginate(cluster=cluster)
    return [arn for page in pages for arn in page["serviceArns"] if arn.rsplit("/", 1)[-1] == name]


def _network(ctx, ec2, hold: dict) -> tuple:
    """An isolated VPC (no internet gateway) with one subnet in each of two zones."""
    vpc_id = ec2.create_vpc(
        CidrBlock="10.83.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _EC2_TAGS}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound", hold=hold))
    zones = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(Filters=[
            {"Name": "state", "Values": ["available"]},
            {"Name": "zone-type", "Values": ["availability-zone"]},
        ])["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"two available zones are needed, the region lists {zones!r}"
    subnet_ids = []
    for index, zone in enumerate(zones[:2]):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=f"10.83.{10 + index}.0/24", AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": _EC2_TAGS}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound",
                                 hold=hold))
        subnet_ids.append(subnet_id)
    return vpc_id, subnet_ids


def _remove_service(ecs, ec2, elbv2, cluster: str, name: str, vpc_id: str, hold: dict) -> None:
    """Delete the service if one was created, then wait until it is INACTIVE and ECS has taken its
    load balancer, interfaces and security groups out of the VPC; until then ``hold`` names it."""
    hold["service"] = f"{name} (removal not confirmed)"
    for arn in _services_named(ecs, cluster, name):
        try:
            ecs.delete_express_gateway_service(serviceArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ServiceNotFoundException", "ServiceNotActiveException"):
                raise

        def state(a=arn):
            try:
                return ecs.describe_express_gateway_service(serviceArn=a)["service"]["status"]["statusCode"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ServiceNotFoundException":
                    return "INACTIVE"
                raise

        _until(state, lambda s: s == "INACTIVE", "service INACTIVE after delete", 900)

    def in_vpc():
        lbs = [lb["LoadBalancerName"] for page in elbv2.get_paginator("describe_load_balancers").paginate()
               for lb in page["LoadBalancers"] if lb.get("VpcId") == vpc_id]
        vpc_filter = [{"Name": "vpc-id", "Values": [vpc_id]}]
        enis = [e["NetworkInterfaceId"] for e in
                ec2.describe_network_interfaces(Filters=vpc_filter)["NetworkInterfaces"]]
        groups = [g["GroupId"] for g in ec2.describe_security_groups(Filters=vpc_filter)["SecurityGroups"]
                  if g["GroupName"] != "default"]
        return {"load_balancers": lbs, "interfaces": enis, "security_groups": groups}

    _until(in_vpc, lambda left: not any(left.values()), "VPC free of service infrastructure", 900)
    hold["service"] = None


def _register(ctx, ecs, family: str, container: dict) -> str:
    arn = ecs.register_task_definition(
        family=family, networkMode="awsvpc", requiresCompatibilities=["FARGATE"],
        cpu="256", memory="512", containerDefinitions=[container], tags=_OWN_TAGS,
    )["taskDefinition"]["taskDefinitionArn"]
    assert _TD_ARN.match(arn), f"RegisterTaskDefinition returned an ARN of unexpected shape: {arn!r}"

    def drop(a=arn):
        ecs.deregister_task_definition(taskDefinition=a)
        ecs.delete_task_definitions(taskDefinitions=[a])

    ctx.on_cleanup(_teardown(drop, "ClientException"))
    return arn


def _assert_refused(answer, what: str) -> None:
    assert isinstance(answer, ClientError), f"{what} was accepted: {answer!r}"
    err = answer.response["Error"]
    got = (err["Code"], err["Message"])
    assert got == _REFUSAL, f"{what} was refused with {got!r}, expected {_REFUSAL!r}"
    status = answer.response["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 400, f"{what} was refused with HTTP {status!r}, expected 400"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateExpressGatewayService refuses a task definition with no container named Main and
    creates no service, whether or not that container maps a port; naming it Main is accepted.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/express-service-getting-started.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_CreateExpressGatewayService.html
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    elbv2 = ctx.client("elbv2")

    hold: dict = {"service": None}
    vpc_id, subnet_ids = _network(ctx, ec2, hold)

    role = ctx.unique_name("sim2real-exp-infra-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": "ecs.amazonaws.com"}}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_EC2_TAGS,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity", hold=hold))
    assert _ROLE_ARN.match(role_arn), f"CreateRole returned an ARN of unexpected shape: {role_arn!r}"
    iam.put_role_policy(RoleName=role, PolicyName="infrastructure",
                        PolicyDocument=json.dumps(_infrastructure_policy()))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="infrastructure"), "NoSuchEntity", hold=hold))

    cluster = ctx.unique_name("sim2real-exp-cluster-")
    ecs.create_cluster(clusterName=cluster, tags=_OWN_TAGS)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    family = ctx.unique_name("sim2real-exp-td-")
    serve = ["python3", "-m", "http.server", "8080"]
    port = [{"containerPort": 8080, "protocol": "tcp", "name": "web"}]
    app_bare = _register(ctx, ecs, family, {"name": "app", "image": _IMAGE, "essential": True,
                                            "command": serve})
    app_port = _register(ctx, ecs, family, {"name": "app", "image": _IMAGE, "essential": True,
                                            "command": serve, "portMappings": port})
    main_port = _register(ctx, ecs, family, {"name": "Main", "image": _IMAGE, "essential": True,
                                             "command": serve, "portMappings": port})

    service = ctx.unique_name("sim2real-exp-svc-")
    base = {
        "cluster": cluster,
        "serviceName": service,
        "infrastructureRoleArn": role_arn,
        "networkConfiguration": {"subnets": subnet_ids},
        "scalingTarget": {"minTaskCount": 0, "maxTaskCount": 1},
        "tags": _OWN_TAGS,
    }
    ctx.on_cleanup(lambda: _remove_service(ecs, ec2, elbv2, cluster, service, vpc_id, hold))

    _assert_refused(_create(ecs, {**base, "taskDefinitionArn": app_bare}),
                    "a task definition whose only container is 'app' with no port mapping")
    assert _services_named(ecs, cluster, service) == [], "the refused request left a service in the cluster"

    _assert_refused(_create(ecs, {**base, "taskDefinitionArn": app_port}),
                    "a task definition whose only container is 'app' with a named TCP port")
    assert _services_named(ecs, cluster, service) == [], "the second refused request left a service"

    created = _create(ecs, {**base, "taskDefinitionArn": main_port})
    if isinstance(created, ClientError):
        raise AssertionError(f"the 'Main' task definition was refused: {created.response['Error']!r}")

    listed = _until(lambda: _services_named(ecs, cluster, service), bool, "the service listed", 60)
    assert len(listed) == 1, f"ListServices shows {len(listed)} ARN(s) named after the service, expected 1"
    service_arn = listed[0]
    assert _SVC_ARN.match(service_arn), f"the listed service ARN has an unexpected shape: {service_arn!r}"

    described = _until(
        lambda: ecs.describe_express_gateway_service(serviceArn=service_arn)["service"],
        lambda s: s["status"]["statusCode"] == "ACTIVE", "service ACTIVE", 600)
    in_use = [c.get("taskDefinitionArn") for c in described["activeConfigurations"]]
    assert in_use == [main_port], (
        f"the active configuration uses {len(in_use)} task definition(s) "
        f"{'matching' if main_port in in_use else 'not matching'} the 'Main' revision"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
