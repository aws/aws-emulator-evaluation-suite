"""update-gateway-without-configuration-leaves-its-alb-desync-mode."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-gateway-without-configuration-leaves-its-alb-desync-mode"
GROUP = "gateways"
SERVICES = ["ecs", "elbv2"]

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_DESYNC = "routing.http.desync_mitigation_mode"
_NO_CONFIG = "configuration is required"
_ELB = "arn:aws:elasticloadbalancing:*:*:"
_OWNED = {"aws:ResourceTag/AmazonECSManaged": "true"}
_ELB_RESOURCES = [
    _ELB + "loadbalancer/app/*/*",
    _ELB + "listener/app/*/*/*",
    _ELB + "listener-rule/app/*/*/*/*",
    _ELB + "targetgroup/*/*",
]
# What ECS needs to run the gateway's shared load balancer and its security group on the account's behalf.
_ROLE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": "iam:CreateServiceLinkedRole",
            "Resource": "arn:aws:iam::*:role/aws-service-role/elasticloadbalancing.amazonaws.com/*",
            "Condition": {"StringEquals": {"iam:AWSServiceName": "elasticloadbalancing.amazonaws.com"}},
        },
        {
            "Effect": "Allow",
            "Action": [
                "elasticloadbalancing:CreateLoadBalancer", "elasticloadbalancing:DeleteLoadBalancer",
                "elasticloadbalancing:ModifyLoadBalancerAttributes", "elasticloadbalancing:SetSecurityGroups",
                "elasticloadbalancing:CreateListener", "elasticloadbalancing:DeleteListener",
                "elasticloadbalancing:ModifyListener", "elasticloadbalancing:CreateRule",
                "elasticloadbalancing:DeleteRule", "elasticloadbalancing:ModifyRule",
                "elasticloadbalancing:SetRulePriorities", "elasticloadbalancing:CreateTargetGroup",
                "elasticloadbalancing:DeleteTargetGroup", "elasticloadbalancing:ModifyTargetGroupAttributes",
                "elasticloadbalancing:RegisterTargets", "elasticloadbalancing:DeregisterTargets",
                "elasticloadbalancing:AddListenerCertificates", "elasticloadbalancing:RemoveListenerCertificates",
            ],
            "Resource": _ELB_RESOURCES,
            "Condition": {"StringEquals": _OWNED},
        },
        {
            "Effect": "Allow",
            "Action": "elasticloadbalancing:AddTags",
            "Resource": _ELB_RESOURCES,
            "Condition": {"StringEquals": {"elasticloadbalancing:CreateAction": [
                "CreateLoadBalancer", "CreateListener", "CreateRule", "CreateTargetGroup",
            ]}},
        },
        {
            "Effect": "Allow",
            "Action": [
                "elasticloadbalancing:Describe*", "ec2:DescribeSecurityGroups", "ec2:DescribeSecurityGroupRules",
                "ec2:DescribeSubnets", "ec2:DescribeVpcs", "ec2:DescribeNetworkInterfaces",
                "ec2:DescribeAvailabilityZones", "ec2:DescribeInternetGateways", "ec2:DescribeRouteTables",
                "acm:DescribeCertificate",
            ],
            "Resource": "*",
        },
        {
            "Effect": "Allow",
            "Action": [
                "elasticloadbalancing:GetLoadBalancerWebACL", "elasticloadbalancing:SetWebACL",
                "elasticloadbalancing:CreateWebACLAssociation", "elasticloadbalancing:DeleteWebACLAssociation",
            ],
            "Resource": _ELB + "loadbalancer/app/*/*",
        },
        {
            "Effect": "Allow",
            "Action": [
                "wafv2:GetWebACL", "wafv2:GetWebACLForResource", "wafv2:AssociateWebACL", "wafv2:DisassociateWebACL",
            ],
            "Resource": "arn:aws:wafv2:*:*:regional/webacl/*/*",
        },
        {"Effect": "Allow", "Action": "ec2:CreateSecurityGroup", "Resource": "arn:aws:ec2:*:*:vpc/*"},
        {
            "Effect": "Allow",
            "Action": [
                "ec2:CreateSecurityGroup", "ec2:CreateTags",
                "ec2:AuthorizeSecurityGroupIngress", "ec2:AuthorizeSecurityGroupEgress",
            ],
            "Resource": ["arn:aws:ec2:*:*:security-group/*", "arn:aws:ec2:*:*:security-group-rule/*"],
            "Condition": {"StringEquals": {"aws:RequestTag/AmazonECSManaged": "true"}},
        },
        {
            "Effect": "Allow",
            "Action": [
                "ec2:AuthorizeSecurityGroupIngress", "ec2:AuthorizeSecurityGroupEgress",
                "ec2:RevokeSecurityGroupIngress", "ec2:RevokeSecurityGroupEgress", "ec2:DeleteSecurityGroup",
            ],
            "Resource": ["arn:aws:ec2:*:*:security-group/*", "arn:aws:ec2:*:*:vpc/*"],
            "Condition": {"StringEquals": _OWNED},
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


def _until(ctx, read, done, what: str, cap_s: float):
    """Poll ``read`` every 2 s until ``done(value)``, bounded by ``cap_s`` and the time left."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(min(cap_s, left - 120.0), 5.0)
    deadline = time.monotonic() + budget
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget:.0f}s; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _gone_within(read_present, what: str, cap_s: float) -> None:
    """Back off from 2 s until ``read_present()`` is false; raise when ``cap_s`` runs out."""
    deadline = time.monotonic() + cap_s
    pause = 2.0
    while read_present():
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still present {cap_s:.0f}s into its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _refused(call) -> tuple[str, str]:
    """The (code, message) a call is refused with; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _make_gateway(ecs, **kwargs) -> str:
    """CreateGateway, retried at most 10 times while the new infrastructure role reaches ECS."""
    pause = 2.0
    for attempt in range(10):
        try:
            return ecs.create_gateway(**kwargs)["gatewayArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidParameterException", "AccessDeniedException"):
                raise
            if attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    raise AssertionError("CreateGateway retries exhausted")


def _associations(ecs, gateway: str, cluster: str) -> list[str]:
    page = ecs.list_gateway_cluster_associations(gateway=gateway, cluster=cluster)
    return [a.get("status") for a in page["gatewayClusterAssociations"]]


def _gateway_listed(ecs, name: str) -> bool:
    return any(g.get("status") != "DELETED" for g in ecs.list_gateways(names=[name])["gateways"])


def _alb_exists(elbv2, arn: str) -> bool:
    try:
        elbv2.describe_load_balancers(LoadBalancerArns=[arn])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
            return False
        raise
    return True


def _desync(elbv2, arn: str) -> str:
    attrs = elbv2.describe_load_balancer_attributes(LoadBalancerArn=arn)["Attributes"]
    return {a["Key"]: a["Value"] for a in attrs}[_DESYNC]


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateGateway with no configuration is refused and its ALB keeps its desync mode, while the
    same update carrying hostSharedAlb sets that mode on the gateway's load balancer."""
    ecs = ctx.client("ecs")
    elbv2 = ctx.client("elbv2")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    net = ctx.network()
    subnets = list(net.subnet_ids[:2])
    assert len(subnets) == 2, f"the network offers {len(net.subnet_ids)} subnet(s); the ALB needs two"
    tag = [{"key": "sim2real", "value": CHECK}]
    albs: list[str] = []
    gateways: list[str] = []

    role = ctx.unique_name("sim2real-gwcfg-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"}, "Action": "sts:AssumeRole",
        }]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def drop_role() -> None:
        # ECS removes the gateway's load balancer with this role, so keep it until both are gone.
        for name in gateways:
            _gone_within(lambda n=name: _gateway_listed(ecs, n), "the gateway", 300)
        for arn in albs:
            _gone_within(lambda a=arn: _alb_exists(elbv2, a), "the gateway's load balancer", 300)
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="gateway-infra"), "NoSuchEntity")()
        iam.delete_role(RoleName=role)

    ctx.on_cleanup(_teardown(drop_role, "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="gateway-infra", PolicyDocument=json.dumps(_ROLE_POLICY))

    sg_name = ctx.unique_name("sim2real-gwcfg-tasks-")
    sg_id = ec2.create_security_group(
        GroupName=sg_name, Description="sim2real gateway service tasks, no ingress", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound"))

    cluster = ecs.create_cluster(clusterName=ctx.unique_name("sim2real-gwcfg-"), tags=tag)["cluster"]["clusterArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    gw_name = ctx.unique_name("sim2real-gwcfg-gw-")
    gateways.append(gw_name)
    gw_arn = _make_gateway(
        ecs, name=gw_name, infrastructureRoleArn=role_arn, deletionProtection=False, tags=tag,
        configuration={"hostSharedAlb": {
            "scheme": "internal", "protocol": "HTTP", "port": 80, "httpDesync": "monitor",
            "networkConfiguration": {"subnets": subnets, "ipAddressType": "ipv4"},
        }},
    )
    assert re.match(r"^arn:aws[a-z-]*:ecs:[a-z0-9-]+:\d{12}:gateway/.+", gw_arn), (
        f"CreateGateway answered gatewayArn {gw_arn!r}"
    )

    def drop_gateway() -> None:
        _teardown(lambda: ecs.disassociate_gateway_from_cluster(gateway=gw_arn, cluster=cluster),
                  "GatewayNotFoundException", "ClusterNotFoundException")()
        _gone_within(lambda: bool(_associations(ecs, gw_arn, cluster)), "the cluster association", 300)
        _teardown(lambda: ecs.delete_gateway(gateway=gw_arn), "GatewayNotFoundException")()
        _gone_within(lambda: _gateway_listed(ecs, gw_name), "the gateway", 300)

    ctx.on_cleanup(drop_gateway)

    def gateway() -> dict:
        return ecs.describe_gateway(gateway=gw_arn)["gateway"]

    _until(ctx, lambda: gateway()["status"], lambda s: s == "ACTIVE", "the gateway reaching ACTIVE", 300)
    ecs.associate_gateway_with_cluster(gateway=gw_arn, cluster=cluster)
    _until(ctx, lambda: _associations(ecs, gw_arn, cluster), lambda s: s == ["ACTIVE"],
           "the cluster association reaching ACTIVE", 300)

    td = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-gwcfg-td-"), networkMode="awsvpc", requiresCompatibilities=["FARGATE"],
        cpu="256", memory="512",
        containerDefinitions=[{
            "name": "app", "image": _IMAGE, "essential": True, "command": ["sleep", "600"],
            "portMappings": [{"name": "web", "containerPort": 8080, "protocol": "tcp", "appProtocol": "http"}],
        }],
        tags=tag,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_task_definitions(taskDefinitions=[td]), "ClientException"))
    ctx.on_cleanup(_teardown(lambda: ecs.deregister_task_definition(taskDefinition=td), "ClientException"))

    # No task starts; the route alone makes the gateway provision its shared load balancer.
    service = ctx.unique_name("sim2real-gwcfg-svc-")
    service_arn = ecs.create_service(
        cluster=cluster, serviceName=service, taskDefinition=td, desiredCount=0, launchType="FARGATE",
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": subnets, "securityGroups": [sg_id], "assignPublicIp": "DISABLED",
        }},
        gatewayConnectors=[{"portName": "web", "filters": {"accessTypes": ["PRIVATE"]}}],
        tags=tag,
    )["service"]["serviceArn"]

    def drop_service() -> None:
        _teardown(lambda: ecs.delete_service(cluster=cluster, service=service, force=True),
                  "ServiceNotFoundException", "ClusterNotFoundException")()
        _gone_within(
            lambda: ecs.describe_services(cluster=cluster, services=[service])["services"][0]["status"] != "INACTIVE",
            "the service", 300,
        )
        _gone_within(lambda: bool(ecs.list_gateway_routes(gateway=gw_arn)["gatewayRoutes"]), "the gateway route", 300)

    ctx.on_cleanup(drop_service)

    routes = _until(
        ctx, lambda: ecs.list_gateway_routes(gateway=gw_arn, service=service_arn)["gatewayRoutes"],
        lambda rs: len(rs) == 1 and rs[0]["status"] in ("ACTIVE", "CREATE_FAILED"),
        "the service's gateway route settling", 900,
    )
    assert routes[0]["status"] == "ACTIVE", f"the service's gateway route settled as {routes[0]['status']!r}"

    def alb_arns() -> list[str]:
        held = ecs.describe_gateway_resources(gateway=gw_arn)["gatewayResources"]["resources"]
        return [r["loadBalancerArn"] for r in held.get("hostSharedAlb", []) if r.get("loadBalancerArn")]

    found = _until(ctx, alb_arns, lambda arns: len(arns) == 1, "the gateway reporting its load balancer", 600)
    albs.extend(found)
    alb = found[0]
    assert re.match(
        r"^arn:aws[a-z-]*:elasticloadbalancing:[a-z0-9-]+:\d{12}:loadbalancer/app/[^/]+/[0-9a-f]+$", alb,
    ), f"the gateway reports load balancer ARN {alb!r}"
    lb = elbv2.describe_load_balancers(LoadBalancerArns=[alb])["LoadBalancers"][0]
    assert (lb["Type"], lb["Scheme"]) == ("application", "internal"), (
        f"the gateway's load balancer reads type/scheme {(lb['Type'], lb['Scheme'])!r}"
    )
    assert _desync(elbv2, alb) == "monitor", f"the gateway's ALB reads desync mode {_desync(elbv2, alb)!r}"

    before = gateway()
    got = _refused(lambda: ecs.update_gateway(gateway=gw_arn, infrastructureRoleArn=role_arn, deletionProtection=False))
    assert got == ("InvalidParameterException", _NO_CONFIG), f"UpdateGateway with no configuration answered {got!r}"
    after = gateway()
    for field in ("status", "configuration", "updatedAt"):
        assert after.get(field) == before.get(field), (
            f"the refused update moved {field} from {before.get(field)!r} to {after.get(field)!r}"
        )
    assert _desync(elbv2, alb) == "monitor", f"the refused update left the ALB at {_desync(elbv2, alb)!r}"

    ecs.update_gateway(
        gateway=gw_arn, infrastructureRoleArn=role_arn, deletionProtection=False,
        configuration={"hostSharedAlb": {"httpDesync": "strictest"}},
    )
    settled = _until(ctx, gateway, lambda g: g["status"] in ("UPDATE_COMPLETE", "UPDATE_FAILED"),
                     "the accepted update settling", 600)
    assert settled["status"] == "UPDATE_COMPLETE", (
        f"the update carrying hostSharedAlb settled as {settled['status']!r}: {settled.get('statusReason')!r}"
    )
    mode = _until(ctx, lambda: _desync(elbv2, alb), lambda m: m == "strictest",
                  "the ALB taking the strictest desync mode", 300)
    assert mode == "strictest", f"the gateway's ALB reads desync mode {mode!r} after the update"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
