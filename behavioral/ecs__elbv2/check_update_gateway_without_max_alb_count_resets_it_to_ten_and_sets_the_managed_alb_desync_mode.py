"""update-gateway-without-max-alb-count-resets-it-to-ten-and-sets-the-managed-alb-desync-mode."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-gateway-without-max-alb-count-resets-it-to-ten-and-sets-the-managed-alb-desync-mode"
GROUP = "gateway-ingress"
SERVICES = ["ecs", "elbv2"]

_MARK = [{"key": "sim2real", "value": CHECK}]
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_PORT_NAME = "web"

# Permissions ECS needs to run the load balancer, listener rules, target groups, security group
# certificate and web ACL association it manages for the gateway's connected services.
_GATEWAY_ROLE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": "iam:CreateServiceLinkedRole",
            "Resource": "*",
            "Condition": {"StringEquals": {"iam:AWSServiceName": "elasticloadbalancing.amazonaws.com"}},
        },
        {
            "Effect": "Allow",
            "Action": [
                "elasticloadbalancing:CreateLoadBalancer", "elasticloadbalancing:DeleteLoadBalancer",
                "elasticloadbalancing:ModifyLoadBalancerAttributes", "elasticloadbalancing:CreateListener",
                "elasticloadbalancing:DeleteListener", "elasticloadbalancing:ModifyListener",
                "elasticloadbalancing:AddListenerCertificates", "elasticloadbalancing:RemoveListenerCertificates",
                "elasticloadbalancing:CreateRule", "elasticloadbalancing:DeleteRule",
                "elasticloadbalancing:ModifyRule", "elasticloadbalancing:SetRulePriorities",
                "elasticloadbalancing:CreateTargetGroup", "elasticloadbalancing:DeleteTargetGroup",
                "elasticloadbalancing:ModifyTargetGroupAttributes", "elasticloadbalancing:RegisterTargets",
                "elasticloadbalancing:DeregisterTargets", "elasticloadbalancing:SetSecurityGroups",
                "elasticloadbalancing:AddTags", "elasticloadbalancing:Describe*",
                "ec2:CreateSecurityGroup", "ec2:DeleteSecurityGroup", "ec2:CreateTags",
                "ec2:AuthorizeSecurityGroupIngress", "ec2:AuthorizeSecurityGroupEgress",
                "ec2:RevokeSecurityGroupIngress", "ec2:RevokeSecurityGroupEgress",
                "ec2:DescribeVpcs", "ec2:DescribeSubnets", "ec2:DescribeRouteTables",
                "ec2:DescribeSecurityGroups", "ec2:DescribeSecurityGroupRules",
                "acm:RequestCertificate", "acm:DescribeCertificate", "acm:DeleteCertificate",
                "acm:AddTagsToCertificate",
                "elasticloadbalancing:GetLoadBalancerWebACL", "elasticloadbalancing:SetWebACL",
                "elasticloadbalancing:CreateWebACLAssociation", "elasticloadbalancing:DeleteWebACLAssociation",
                "wafv2:GetWebACL", "wafv2:GetWebACLForResource", "wafv2:AssociateWebACL", "wafv2:DisassociateWebACL",
            ],
            "Resource": "*",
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


def _poll(ctx, read, done, what: str, cap_s: float):
    """Read until ``done(value)``, backing off from 1 s; raise with the last value on timeout."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(20.0, min(cap_s, left - 120.0))
    deadline = time.monotonic() + budget
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"waited {budget:.0f}s for {what}; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)


def _associations(ecs, gateway_arn: str) -> dict[str, str]:
    """Cluster ARN to association status, over every status a listing can carry."""
    found: dict[str, str] = {}
    token = None
    while True:
        extra = {"nextToken": token} if token else {}
        page = ecs.list_gateway_cluster_associations(
            gateway=gateway_arn, status=["ACTIVE", "DISASSOCIATING", "INACTIVE"], **extra
        )
        for row in page.get("gatewayClusterAssociations", []):
            found[row["clusterArn"]] = row["status"]
        token = page.get("nextToken")
        if not token:
            return found


def _routes(ecs, service_arn: str) -> list[dict]:
    rows, token = [], None
    while True:
        extra = {"nextToken": token} if token else {}
        page = ecs.list_gateway_routes(service=service_arn, **extra)
        rows.extend(page.get("gatewayRoutes", []))
        token = page.get("nextToken")
        if not token:
            return rows


def _listed_gateways(ecs, name: str) -> list[tuple[str, str]]:
    return [(g["gatewayArn"], g["status"]) for g in ecs.list_gateways(names=[name]).get("gateways", [])]


def _open_gateway(ctx, ecs, name: str, role_arn: str, subnets: list[str]) -> str:
    """CreateGateway, retried while the role created just before is not yet assumable."""
    token = str(uuid.uuid4())
    for attempt in range(10):
        try:
            return ecs.create_gateway(
                name=name, infrastructureRoleArn=role_arn, clientToken=token, deletionProtection=False,
                configuration={"hostSharedAlb": {
                    "scheme": "internal",
                    "maxAlbCount": 3,
                    "httpDesync": "monitor",
                    "networkConfiguration": {"subnets": subnets, "ipAddressType": "ipv4"},
                }},
                tags=_MARK,
            )["gatewayArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            unassumable = err["Code"] == "AccessDeniedException" or "assume" in err.get("Message", "").lower()
            if not unassumable or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))  # IAM propagation of the new role
    raise AssertionError("CreateGateway never accepted the role")


def _desync_mode(elbv2, lb_arn: str):
    attrs = elbv2.describe_load_balancer_attributes(LoadBalancerArn=lb_arn)["Attributes"]
    return {a["Key"]: a["Value"] for a in attrs}.get("routing.http.desync_mitigation_mode")


def _shared_alb(ecs, gw_arn: str) -> tuple[str, dict]:
    gw = ecs.describe_gateway(gateway=gw_arn)["gateway"]
    return gw["status"], gw["configuration"]["hostSharedAlb"]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An UpdateGateway that omits maxAlbCount resets the gateway's load balancer ceiling to the default
    of 10, while the httpDesync it does send reaches the Application Load Balancer the gateway manages
    as that balancer's desync mitigation mode.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/gateway-managing.html
    """
    ecs, elbv2, ec2, iam = ctx.client("ecs"), ctx.client("elbv2"), ctx.client("ec2"), ctx.client("iam")
    net = ctx.network()
    subnets = list(net.subnet_ids[:2])
    assert len(subnets) == 2, f"the network offers {len(net.subnet_ids)} subnet(s); two are needed"
    state = {"gateway_gone": False}

    role = ctx.unique_name("sim2real-gwcap-role-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"}, "Action": "sts:AssumeRole",
        }]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _drop_role() -> None:
        if not state["gateway_gone"]:
            raise AssertionError("the gateway role was kept: its gateway was not confirmed deleted")
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="gateway-ingress"), "NoSuchEntity")()
        _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()

    ctx.on_cleanup(_drop_role)
    iam.put_role_policy(RoleName=role, PolicyName="gateway-ingress", PolicyDocument=json.dumps(_GATEWAY_ROLE_POLICY))

    sg_name = ctx.unique_name("sim2real-gwcap-task-")
    task_sg = ec2.create_security_group(
        GroupName=sg_name, Description="sim2real gateway service tasks", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=task_sg), "InvalidGroup.NotFound"))

    cluster_arn = ecs.create_cluster(clusterName=ctx.unique_name("sim2real-gwcap-"), tags=_MARK)["cluster"]["clusterArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster_arn), "ClusterNotFoundException"))

    gw_name = ctx.unique_name("sim2real-gwcap-")
    gw_arn = _open_gateway(ctx, ecs, gw_name, role_arn, subnets)

    def _drop_gateway() -> None:
        if gw_arn in {a for a, _ in _listed_gateways(ecs, gw_name)}:
            _poll(ctx, lambda: _shared_alb(ecs, gw_arn)[0], lambda s: s != "UPDATE_IN_PROGRESS",
                  "the gateway update to settle during cleanup", 300)
            _teardown(lambda: ecs.disassociate_gateway_from_cluster(gateway=gw_arn, cluster=cluster_arn),
                      "ResourceNotFoundException", "ClusterNotFoundException", "GatewayNotFoundException")()
            _poll(ctx, lambda: _associations(ecs, gw_arn), lambda a: cluster_arn not in a,
                  "the association to leave during cleanup", 600)
            _teardown(lambda: ecs.delete_gateway(gateway=gw_arn), "GatewayNotFoundException")()
            _poll(ctx, lambda: _listed_gateways(ecs, gw_name), lambda g: not g,
                  "the gateway to leave ListGateways during cleanup", 300)
        state["gateway_gone"] = True

    ctx.on_cleanup(_drop_gateway)

    joined = ecs.associate_gateway_with_cluster(gateway=gw_arn, cluster=cluster_arn)
    assert joined["status"] == "ACTIVE", f"associating the cluster answered {joined['status']!r}"

    td_arn = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-gwcap-td-"), networkMode="awsvpc", requiresCompatibilities=["FARGATE"],
        cpu="256", memory="512", tags=_MARK,
        containerDefinitions=[{
            "name": "app", "image": _IMAGE, "essential": True, "command": ["sleep", "3600"],
            "portMappings": [{"name": _PORT_NAME, "containerPort": 8080, "protocol": "tcp", "appProtocol": "http"}],
        }],
    )["taskDefinition"]["taskDefinitionArn"]

    def _drop_td() -> None:
        _teardown(lambda: ecs.deregister_task_definition(taskDefinition=td_arn), "ClientException")()
        _teardown(lambda: ecs.delete_task_definitions(taskDefinitions=[td_arn]), "ClientException")()

    ctx.on_cleanup(_drop_td)

    # No task runs: the connector alone makes the gateway provision its load balancer.
    service_arn = ecs.create_service(
        cluster=cluster_arn, serviceName=ctx.unique_name("sim2real-gwcap-svc-"), taskDefinition=td_arn,
        desiredCount=0, launchType="FARGATE",
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": subnets, "securityGroups": [task_sg], "assignPublicIp": "DISABLED"}},
        gatewayConnectors=[{"portName": _PORT_NAME, "filters": {"accessTypes": ["PRIVATE"]}}],
        tags=_MARK,
    )["service"]["serviceArn"]

    def _drop_service() -> None:
        _teardown(lambda: ecs.delete_service(cluster=cluster_arn, service=service_arn, force=True),
                  "ServiceNotFoundException", "ClusterNotFoundException")()
        _poll(ctx, lambda: ecs.describe_services(cluster=cluster_arn, services=[service_arn])["services"],
              lambda s: not s or s[0]["status"] == "INACTIVE", "the service to read INACTIVE", 420)

    ctx.on_cleanup(_drop_service)

    routes = _poll(ctx, lambda: _routes(ecs, service_arn),
                   lambda rs: len(rs) == 1 and rs[0]["status"] in ("ACTIVE", "CREATE_FAILED"),
                   "the service's gateway route to settle", 1200)
    assert routes[0]["status"] == "ACTIVE", f"the service's gateway route settled as {routes[0]['status']!r}"

    infra = ecs.describe_gateway_resources(gateway=gw_arn)["gatewayResources"]["resources"]["hostSharedAlb"]
    assert len(infra) == 1, f"the gateway manages {len(infra)} load balancers for one service, expected 1"
    lb_arn = infra[0]["loadBalancerArn"]

    status, before = _shared_alb(ecs, gw_arn)
    assert (before.get("maxAlbCount"), before.get("httpDesync")) == (3, "monitor"), (
        f"the gateway reads maxAlbCount {before.get('maxAlbCount')!r} and httpDesync {before.get('httpDesync')!r}, "
        "expected 3 and 'monitor' as created"
    )
    mode = _poll(ctx, lambda: _desync_mode(elbv2, lb_arn), lambda m: m == "monitor",
                 "the managed load balancer to carry the created desync mode", 300)
    assert mode == "monitor", f"the managed load balancer's desync mode reads {mode!r}"

    reply = ecs.update_gateway(
        gateway=gw_arn, infrastructureRoleArn=role_arn, deletionProtection=False,
        configuration={"hostSharedAlb": {"httpDesync": "strictest"}},
    )
    assert reply["gatewayArn"] == gw_arn, "UpdateGateway answered for another gateway"

    # Wait for the sent httpDesync under a terminal status, so a read still showing the old state
    # never ends the wait.
    status, after = _poll(
        ctx, lambda: _shared_alb(ecs, gw_arn),
        lambda r: r[0] == "UPDATE_FAILED" or (r[0] == "UPDATE_COMPLETE" and r[1].get("httpDesync") == "strictest"),
        "the gateway to read httpDesync 'strictest' under a terminal update status", 600,
    )
    if status != "UPDATE_COMPLETE":
        detail = ecs.describe_gateway(gateway=gw_arn)["gateway"]
        raise AssertionError(
            f"the update settled as {status!r}, expected 'UPDATE_COMPLETE'; "
            f"failures {[(f.get('operation'), f.get('errorCode')) for f in detail.get('failures', [])]!r}"
        )
    seen = (after.get("maxAlbCount"), after.get("httpDesync"), after.get("currentAlbCount"))
    assert seen == (10, "strictest", 1), (
        f"after an update without maxAlbCount the gateway reads maxAlbCount, httpDesync, currentAlbCount {seen!r}, "
        "expected the default 10, 'strictest' and the one load balancer it runs"
    )
    mode = _poll(ctx, lambda: _desync_mode(elbv2, lb_arn), lambda m: m == "strictest",
                 "the managed load balancer to take the updated desync mode", 300)
    assert mode == "strictest", f"the managed load balancer's desync mode reads {mode!r}, expected 'strictest'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
