"""update-service-empty-gateway-connectors-drops-gateway-routes."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-service-empty-gateway-connectors-drops-gateway-routes"
GROUP = "gateway"
SERVICES = ["ecs"]

_ALB = "arn:aws:elasticloadbalancing:*:*:"
_MANAGED = {"aws:ResourceTag/AmazonECSManaged": "true"}

# What the gateway's infrastructure role may do: run the ECS-managed load balancer, its security
# groups and its certificates, each scoped to resources ECS tags as its own.
_INFRA_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "LoadBalancerServiceLinkedRole",
            "Effect": "Allow",
            "Action": "iam:CreateServiceLinkedRole",
            "Resource": "arn:aws:iam::*:role/aws-service-role/elasticloadbalancing.amazonaws.com/*",
            "Condition": {"StringEquals": {"iam:AWSServiceName": "elasticloadbalancing.amazonaws.com"}},
        },
        {
            "Sid": "ManageTaggedLoadBalancing",
            "Effect": "Allow",
            "Action": [
                f"elasticloadbalancing:{verb}"
                for verb in (
                    "CreateLoadBalancer", "DeleteLoadBalancer", "ModifyLoadBalancerAttributes",
                    "CreateListener", "DeleteListener", "ModifyListener",
                    "AddListenerCertificates", "RemoveListenerCertificates",
                    "CreateRule", "DeleteRule", "ModifyRule", "SetRulePriorities",
                    "CreateTargetGroup", "DeleteTargetGroup", "ModifyTargetGroupAttributes",
                    "RegisterTargets", "DeregisterTargets", "SetSecurityGroups",
                )
            ],
            "Resource": [
                _ALB + "loadbalancer/app/*/*",
                _ALB + "listener/app/*/*/*",
                _ALB + "listener-rule/app/*/*/*/*",
                _ALB + "targetgroup/*/*",
            ],
            "Condition": {"StringEquals": _MANAGED},
        },
        {
            "Sid": "TagOnCreate",
            "Effect": "Allow",
            "Action": "elasticloadbalancing:AddTags",
            "Resource": [
                _ALB + "loadbalancer/app/*/*",
                _ALB + "listener/app/*/*/*",
                _ALB + "listener-rule/app/*/*/*/*",
                _ALB + "targetgroup/*/*",
            ],
            "Condition": {
                "StringEquals": {
                    "elasticloadbalancing:CreateAction": [
                        "CreateLoadBalancer", "CreateListener", "CreateRule", "CreateTargetGroup",
                    ]
                }
            },
        },
        {
            "Sid": "SecurityGroupInVpc",
            "Effect": "Allow",
            "Action": "ec2:CreateSecurityGroup",
            "Resource": "arn:aws:ec2:*:*:vpc/*",
        },
        {
            "Sid": "SecurityGroupCreateTagged",
            "Effect": "Allow",
            "Action": [
                "ec2:CreateSecurityGroup",
                "ec2:AuthorizeSecurityGroupIngress",
                "ec2:AuthorizeSecurityGroupEgress",
            ],
            "Resource": ["arn:aws:ec2:*:*:security-group/*", "arn:aws:ec2:*:*:security-group-rule/*"],
            "Condition": {"StringEquals": {"aws:RequestTag/AmazonECSManaged": "true"}},
        },
        {
            "Sid": "SecurityGroupManageTagged",
            "Effect": "Allow",
            "Action": [
                "ec2:AuthorizeSecurityGroupIngress",
                "ec2:AuthorizeSecurityGroupEgress",
                "ec2:RevokeSecurityGroupIngress",
                "ec2:RevokeSecurityGroupEgress",
                "ec2:DeleteSecurityGroup",
            ],
            "Resource": ["arn:aws:ec2:*:*:security-group/*", "arn:aws:ec2:*:*:vpc/*"],
            "Condition": {"StringEquals": _MANAGED},
        },
        {
            "Sid": "SecurityGroupTagOnCreate",
            "Effect": "Allow",
            "Action": "ec2:CreateTags",
            "Resource": ["arn:aws:ec2:*:*:security-group/*", "arn:aws:ec2:*:*:security-group-rule/*"],
            "Condition": {
                "StringEquals": {
                    "ec2:CreateAction": [
                        "CreateSecurityGroup",
                        "AuthorizeSecurityGroupIngress",
                        "AuthorizeSecurityGroupEgress",
                    ]
                }
            },
        },
        {
            "Sid": "CertificateRequestTagged",
            "Effect": "Allow",
            "Action": "acm:RequestCertificate",
            "Resource": "arn:aws:acm:*:*:certificate/*",
            "Condition": {"StringEquals": {"aws:RequestTag/AmazonECSManaged": "true"}},
        },
        {
            "Sid": "CertificateManageTagged",
            "Effect": "Allow",
            "Action": ["acm:AddTagsToCertificate", "acm:DeleteCertificate"],
            "Resource": "arn:aws:acm:*:*:certificate/*",
            "Condition": {"StringEquals": _MANAGED},
        },
        {
            "Sid": "Reads",
            "Effect": "Allow",
            "Action": [
                "acm:DescribeCertificate",
                "elasticloadbalancing:DescribeLoadBalancers",
                "elasticloadbalancing:DescribeListeners",
                "elasticloadbalancing:DescribeRules",
                "elasticloadbalancing:DescribeTargetGroups",
                "elasticloadbalancing:DescribeTargetHealth",
                "ec2:DescribeVpcs",
                "ec2:DescribeSubnets",
                "ec2:DescribeRouteTables",
                "ec2:DescribeSecurityGroups",
                "ec2:DescribeSecurityGroupRules",
            ],
            "Resource": "*",
        },
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _wait_for(ctx, read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``, backing off from 2 s; raise naming the last value."""
    deadline = time.monotonic() + min(budget_s, max(30.0, (ctx.time_left() or budget_s) - 60.0))
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _all_routes(ecs, **scope) -> list[dict]:
    routes, token = [], None
    while True:
        page = ecs.list_gateway_routes(**scope, **({"nextToken": token} if token else {}))
        routes.extend(page.get("gatewayRoutes", []))
        token = page.get("nextToken")
        if not token:
            return routes


def _gateway_status(ecs, name: str):
    found = ecs.list_gateways(names=[name]).get("gateways", [])
    return found[0]["status"] if found else None


def _association_status(ecs, gateway_arn: str, cluster_arn: str):
    rows = ecs.list_gateway_cluster_associations(gateway=gateway_arn, cluster=cluster_arn)
    statuses = [a["status"] for a in rows.get("gatewayClusterAssociations", [])]
    return statuses[0] if statuses else None


def _create_gateway(ecs, name: str, role_arn: str, subnets: list[str]) -> str:
    """CreateGateway, retried while the new infrastructure role is not yet assumable."""
    token = str(uuid.uuid4())
    for attempt in range(10):
        try:
            return ecs.create_gateway(
                name=name,
                infrastructureRoleArn=role_arn,
                clientToken=token,
                deletionProtection=False,
                configuration={
                    "hostSharedAlb": {
                        "scheme": "internal",
                        "protocol": "HTTPS",
                        "networkConfiguration": {"subnets": subnets, "ipAddressType": "ipv4"},
                    }
                },
                tags=[{"key": "sim2real", "value": CHECK}],
            )["gatewayArn"]
        except ClientError as exc:
            # A role created moments ago answers AccessDenied, worded either way, until it propagates.
            propagating = exc.response["Error"]["Code"] == "AccessDeniedException" or (
                "assume" in exc.response["Error"].get("Message", "").lower()
            )
            if not propagating or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))  # IAM propagation of the role created just before
    raise AssertionError("unreachable")


def _delete_gateway(ecs, gateway_arn: str, name: str, cluster_arn: str) -> None:
    """Disassociate the cluster, delete the gateway, and wait until neither lists."""
    deadline = time.monotonic() + 600
    try:
        ecs.disassociate_gateway_from_cluster(gateway=gateway_arn, cluster=cluster_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("GatewayNotFoundException", "ClusterNotFoundException"):
            raise
    pause = 2.0
    while _association_status(ecs, gateway_arn, cluster_arn) is not None:
        if time.monotonic() > deadline:
            raise AssertionError("gateway cluster association still listed after 600 s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    try:
        ecs.delete_gateway(gateway=gateway_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "GatewayNotFoundException":
            raise
    pause = 2.0
    while _gateway_status(ecs, name) is not None:
        if time.monotonic() > deadline:
            raise AssertionError(f"gateway still listed after 600 s: {_gateway_status(ecs, name)!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _delete_service(ecs, cluster_arn: str, service_arn: str) -> None:
    """Force-delete the service and wait until it reads INACTIVE, so its routes are released."""
    try:
        ecs.delete_service(cluster=cluster_arn, service=service_arn, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ServiceNotFoundException", "ClusterNotFoundException"):
            return
        raise
    deadline = time.monotonic() + 300
    pause = 2.0
    while True:
        status = ecs.describe_services(cluster=cluster_arn, services=[service_arn])["services"]
        if not status or status[0]["status"] == "INACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"service still reads {status[0]['status']!r} 300 s after delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _delete_role(iam, role: str) -> None:
    iam.delete_role_policy(RoleName=role, PolicyName="gateway-infrastructure")
    iam.delete_role(RoleName=role)


@tags(
    "axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control",
)
def run(ctx) -> None:
    """UpdateService with an empty gatewayConnectors list removes the service's gateway route,
    while the gateway and its cluster association stay ACTIVE after the service disconnects.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/gateway-connect-service.html
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    net = ctx.network()
    subnets = list(net.subnet_ids[:2])
    assert len(subnets) == 2, f"the run's network has {len(net.subnet_ids)} subnet(s), two needed"

    role = ctx.unique_name("sim2real-ecsgw-infra-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "ecs.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="gateway-infrastructure", PolicyDocument=json.dumps(_INFRA_POLICY)
    )
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))

    sg_name = ctx.unique_name("sim2real-ecsgw-tasks-")
    sg_id = ec2.create_security_group(
        GroupName=sg_name,
        Description="sim2real tasks behind a private gateway, no ingress",
        VpcId=net.vpc_id,
        TagSpecifications=[{
            "ResourceType": "security-group",
            "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": sg_name}],
        }],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound"))

    cluster_arn = ecs.create_cluster(
        clusterName=ctx.unique_name("sim2real-ecsgw-"), tags=[{"key": "sim2real", "value": CHECK}]
    )["cluster"]["clusterArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster_arn), "ClusterNotFoundException"))

    gateway_name = ctx.unique_name("sim2real-gw-")
    gateway_arn = _create_gateway(ecs, gateway_name, role_arn, subnets)
    ctx.on_cleanup(lambda: _delete_gateway(ecs, gateway_arn, gateway_name, cluster_arn))
    ecs.associate_gateway_with_cluster(gateway=gateway_arn, cluster=cluster_arn)
    _wait_for(
        ctx, lambda: _association_status(ecs, gateway_arn, cluster_arn), lambda s: s == "ACTIVE",
        "the cluster association to become ACTIVE", 300,
    )

    td_arn = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-ecsgw-td-"),
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        containerDefinitions=[{
            "name": "web",
            "image": "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
                     "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459",
            "essential": True,
            "command": ["sleep", "3600"],
            "portMappings": [{"name": "http", "containerPort": 8080, "protocol": "tcp", "appProtocol": "http"}],
        }],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(_teardown(
        lambda: ecs.delete_task_definitions(taskDefinitions=[td_arn]), "ClientException",
    ))
    ctx.on_cleanup(_teardown(lambda: ecs.deregister_task_definition(taskDefinition=td_arn), "ClientException"))

    # desiredCount 0: the route is provisioned for the service, and no task ever starts.
    service_arn = ecs.create_service(
        cluster=cluster_arn,
        serviceName=ctx.unique_name("sim2real-ecsgw-svc-"),
        taskDefinition=td_arn,
        desiredCount=0,
        launchType="FARGATE",
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": subnets, "securityGroups": [sg_id], "assignPublicIp": "DISABLED",
        }},
        gatewayConnectors=[{"portName": "http", "filters": {"accessTypes": ["PRIVATE"]}}],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["service"]["serviceArn"]
    ctx.on_cleanup(lambda: _delete_service(ecs, cluster_arn, service_arn))

    routes = _wait_for(
        ctx,
        lambda: _all_routes(ecs, cluster=cluster_arn, service=service_arn),
        lambda rs: len(rs) == 1 and rs[0]["status"] in ("ACTIVE", "CREATE_FAILED"),
        "the service's gateway route to settle", 1200,
    )
    route = routes[0]
    assert route["status"] == "ACTIVE", f"the connected service's route settled as {route['status']!r}"
    assert route["gatewayArn"] == gateway_arn, "the route belongs to a gateway other than the cluster's"
    assert route["serviceContainerPortName"] == "http", (
        f"the route targets port name {route['serviceContainerPortName']!r}, expected 'http'"
    )

    ecs.update_service(cluster=cluster_arn, service=service_arn, gatewayConnectors=[])

    remaining = _wait_for(
        ctx,
        lambda: [r for r in _all_routes(ecs, gateway=gateway_arn) if r["serviceArn"] == service_arn],
        lambda rs: rs == [],
        "the disconnected service's route to be removed", 1200,
    )
    assert remaining == [], f"routes still list for the disconnected service: {remaining!r}"

    gone = _refusal(lambda: ecs.describe_gateway_route(gatewayRouteArn=route["gatewayRouteArn"]))
    assert gone == ("ResourceNotFoundException", "Gateway route not found."), (
        f"describing the removed route answered {gone!r}"
    )

    assert _gateway_status(ecs, gateway_name) == "ACTIVE", (
        f"the gateway reads {_gateway_status(ecs, gateway_name)!r} after its only service disconnected"
    )
    assert _association_status(ecs, gateway_arn, cluster_arn) == "ACTIVE", (
        "the cluster association reads "
        f"{_association_status(ecs, gateway_arn, cluster_arn)!r} after the service disconnected"
    )
    service = ecs.describe_services(cluster=cluster_arn, services=[service_arn])["services"][0]
    assert service["status"] == "ACTIVE", f"the disconnected service reads {service['status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
