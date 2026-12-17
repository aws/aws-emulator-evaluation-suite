"""gateway-association-places-no-load-balancer-enis-until-a-service-opts-in."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-association-places-no-load-balancer-enis-until-a-service-opts-in"
GROUP = "gateway-ingress"
SERVICES = ["ec2", "ecs"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_ECS_LABEL = [{"key": "sim2real", "value": CHECK}]
_VPC_CIDR = "10.71.0.0/16"
# Two subnets in two zones for each gateway: one that opts a service in, one that only associates.
_SUBNET_CIDRS = {"ctrl": ("10.71.10.0/24", "10.71.20.0/24"), "held": ("10.71.30.0/24", "10.71.40.0/24")}
_PORT = "http-app"
# An AWS-published base image pinned by digest; the service runs no task.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_ROUTE_WAIT_S = 1200
_DRAIN_WAIT_S = 780

# What ECS needs, acting as the gateway's infrastructure role, to run the shared load balancer
# and the per-service listener rules, target groups, security group and certificate.
_INFRA_ACTIONS = [
    "elasticloadbalancing:CreateLoadBalancer", "elasticloadbalancing:DeleteLoadBalancer",
    "elasticloadbalancing:ModifyLoadBalancerAttributes", "elasticloadbalancing:SetSecurityGroups",
    "elasticloadbalancing:CreateListener", "elasticloadbalancing:ModifyListener",
    "elasticloadbalancing:DeleteListener", "elasticloadbalancing:AddListenerCertificates",
    "elasticloadbalancing:RemoveListenerCertificates", "elasticloadbalancing:CreateRule",
    "elasticloadbalancing:ModifyRule", "elasticloadbalancing:DeleteRule",
    "elasticloadbalancing:SetRulePriorities", "elasticloadbalancing:CreateTargetGroup",
    "elasticloadbalancing:ModifyTargetGroupAttributes", "elasticloadbalancing:DeleteTargetGroup",
    "elasticloadbalancing:RegisterTargets", "elasticloadbalancing:DeregisterTargets",
    "elasticloadbalancing:AddTags", "elasticloadbalancing:Describe*",
    "elasticloadbalancing:GetLoadBalancerWebACL", "elasticloadbalancing:SetWebACL",
    "elasticloadbalancing:CreateWebACLAssociation", "elasticloadbalancing:DeleteWebACLAssociation",
    "ec2:DescribeVpcs", "ec2:DescribeSubnets", "ec2:DescribeRouteTables",
    "ec2:DescribeSecurityGroups", "ec2:DescribeSecurityGroupRules", "ec2:CreateSecurityGroup",
    "ec2:DeleteSecurityGroup", "ec2:CreateTags", "ec2:AuthorizeSecurityGroupIngress",
    "ec2:RevokeSecurityGroupIngress", "ec2:AuthorizeSecurityGroupEgress",
    "ec2:RevokeSecurityGroupEgress",
    "acm:RequestCertificate", "acm:DescribeCertificate", "acm:DeleteCertificate",
    "acm:AddTagsToCertificate",
    "wafv2:GetWebACL", "wafv2:GetWebACLForResource", "wafv2:AssociateWebACL",
    "wafv2:DisassociateWebACL",
]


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


def _until(ctx, read, ok, what: str, cap_s: float):
    """Read until ``ok(value)``; back off from 1 s and raise with the last value at the deadline."""
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(cap_s, left - 60.0))
    pause = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _shaped(value, pattern: str, what: str):
    """Return ``value`` once it fully matches the form AWS documents for it."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), f"{what} has another shape: {value!r}"
    return value


def _subnet_enis(ec2, subnet_ids: list[str]) -> list[dict]:
    rows = []
    for page in ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "subnet-id", "Values": subnet_ids}]
    ):
        rows.extend(page["NetworkInterfaces"])
    return rows


def _vpc_enis(ec2, vpc_id: str) -> list[dict]:
    rows = []
    for page in ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    ):
        rows.extend(page["NetworkInterfaces"])
    return rows


def _foreign_groups(ec2, vpc_id: str, mine: set[str]) -> list[str]:
    """Security groups in the VPC that neither the check made nor the VPC came with."""
    found = []
    for page in ec2.get_paginator("describe_security_groups").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    ):
        found += [g["GroupId"] for g in page["SecurityGroups"]
                  if g["GroupName"] != "default" and g["GroupId"] not in mine]
    return found


def _two_zones(ec2) -> list[str]:
    zones = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"the region lists {zones!r}; a gateway needs two zones"
    return zones[:2]


def _routes(ecs, service_arn: str) -> list[dict]:
    rows, token = [], None
    while True:
        page = ecs.list_gateway_routes(service=service_arn, **({"nextToken": token} if token else {}))
        rows += page.get("gatewayRoutes", [])
        token = page.get("nextToken")
        if not token:
            return rows


def _gateway_albs(ecs, gateway_arn: str) -> list[str]:
    res = ecs.describe_gateway_resources(gateway=gateway_arn).get("gatewayResources") or {}
    return [r["loadBalancerArn"] for r in (res.get("resources") or {}).get("hostSharedAlb", [])]


def _gateway_listed(ecs, name: str) -> bool:
    return bool(ecs.list_gateways(names=[name]).get("gateways"))


def _associated(ecs, gateway_arn: str, cluster_arn: str) -> bool:
    page = ecs.list_gateway_cluster_associations(gateway=gateway_arn, cluster=cluster_arn,
                                                 status=["ACTIVE", "DISASSOCIATING"])
    return bool(page.get("gatewayClusterAssociations"))


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Associating a gateway with a cluster places no load balancer interface in its subnets; an
    existing service gets one only when its own update opts in, and then in each gateway subnet.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/gateway-managing.html
    """
    ec2, ecs, iam = ctx.client("ec2"), ctx.client("ecs"), ctx.client("iam")
    acct, region = re.escape(ctx.account), re.escape(ctx.region)

    role = ctx.unique_name("sim2real-xsvc-gwopt-")[:64]
    role_arn = iam.create_role(
        RoleName=role, Tags=_LABEL,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"}, "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    _shaped(role_arn, rf"arn:aws[a-z-]*:iam::{acct}:role/{re.escape(role)}", "the CreateRole ARN")
    partition = role_arn.split(":")[1]
    iam.put_role_policy(
        RoleName=role, PolicyName="ingress",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": _INFRA_ACTIONS, "Resource": "*"},
            {"Effect": "Allow", "Action": "iam:CreateServiceLinkedRole", "Resource": "*",
             "Condition": {"StringEquals": {"iam:AWSServiceName": "elasticloadbalancing.amazonaws.com"}}},
        ]}),
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="ingress"), "NoSuchEntity"))

    vpc_id = ec2.create_vpc(
        CidrBlock=_VPC_CIDR, TagSpecifications=[{"ResourceType": "vpc", "Tags": _LABEL}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _shaped(vpc_id, r"vpc-[0-9a-f]{8}(?:[0-9a-f]{9})?", "the CreateVpc id")
    zones = _two_zones(ec2)
    subnets: dict[str, list[str]] = {}
    groups: dict[str, str] = {}
    for leg, cidrs in _SUBNET_CIDRS.items():
        subnets[leg] = []
        for cidr, zone in zip(cidrs, zones):
            sid = ec2.create_subnet(
                VpcId=vpc_id, CidrBlock=cidr, AvailabilityZone=zone,
                TagSpecifications=[{"ResourceType": "subnet", "Tags": _LABEL}])["Subnet"]["SubnetId"]
            ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
            subnets[leg].append(_shaped(sid, r"subnet-[0-9a-f]{8}(?:[0-9a-f]{9})?", "a CreateSubnet id"))
        for purpose in ("edge", "tasks"):
            gid = ec2.create_security_group(
                GroupName=ctx.unique_name(f"sim2real-xsvc-gwopt-{leg}-{purpose}-"), VpcId=vpc_id,
                Description=f"sim2real gateway {leg} {purpose}",
                TagSpecifications=[{"ResourceType": "security-group", "Tags": _LABEL}])["GroupId"]
            ctx.on_cleanup(_teardown(lambda g=gid: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound"))
            groups[f"{leg}-{purpose}"] = _shaped(gid, r"sg-[0-9a-f]{8}(?:[0-9a-f]{9})?", "a CreateSecurityGroup id")

    def _drain() -> None:
        # Each gateway removes its load balancer and the service's group after its own delete.
        _until(ctx, lambda: [e["NetworkInterfaceId"] for e in _vpc_enis(ec2, vpc_id)], lambda v: not v,
               "the VPC's network interfaces to be released", _DRAIN_WAIT_S)
        _until(ctx, lambda: _foreign_groups(ec2, vpc_id, set(groups.values())), lambda v: not v,
               "the gateway-made security groups to be removed", _DRAIN_WAIT_S)

    ctx.on_cleanup(_drain)

    td_arn = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-xsvc-gwopt-"), networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"], cpu="256", memory="512", tags=_ECS_LABEL,
        containerDefinitions=[{
            "name": "web", "image": _IMAGE, "essential": True, "command": ["sleep", "600"],
            "portMappings": [{"name": _PORT, "containerPort": 8080, "protocol": "tcp", "appProtocol": "http"}],
        }],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_task_definitions(taskDefinitions=[td_arn]), "ClientException"))
    ctx.on_cleanup(_teardown(lambda: ecs.deregister_task_definition(taskDefinition=td_arn), "ClientException"))

    clusters: dict[str, str] = {}
    gateways: dict[str, str] = {}
    services: dict[str, str] = {}
    for leg in _SUBNET_CIDRS:
        cluster_name = ctx.unique_name(f"sim2real-xsvc-gwopt-{leg}-")
        cluster_arn = ecs.create_cluster(clusterName=cluster_name, tags=_ECS_LABEL)["cluster"]["clusterArn"]
        ctx.on_cleanup(_teardown(lambda c=cluster_arn: ecs.delete_cluster(cluster=c), "ClusterNotFoundException"))
        clusters[leg] = _shaped(
            cluster_arn, rf"arn:{partition}:ecs:{region}:{acct}:cluster/{re.escape(cluster_name)}",
            "the CreateCluster ARN")

        gw_name = ctx.unique_name(f"sim2real-xsvc-gwopt-{leg}-")
        token = str(uuid.uuid4())
        gw_arn = None
        for attempt in range(10):
            try:
                gw_arn = ecs.create_gateway(
                    name=gw_name, infrastructureRoleArn=role_arn, clientToken=token, deletionProtection=False,
                    configuration={"hostSharedAlb": {
                        "scheme": "internal", "maxAlbCount": 2,
                        "networkConfiguration": {"subnets": subnets[leg],
                                                 "inboundSecurityGroup": groups[f"{leg}-edge"],
                                                 "ipAddressType": "ipv4"},
                    }},
                    tags=_ECS_LABEL,
                )["gatewayArn"]
                break
            except ClientError as exc:
                # A role made moments ago is refused until IAM propagates it.
                if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                    raise
                time.sleep(min(2 ** attempt, 20))
        _shaped(gw_arn, rf"arn:{partition}:ecs:{region}:{acct}:gateway/.+", "the CreateGateway ARN")
        gateways[leg] = gw_arn

        def _drop_gateway(gw_arn=gw_arn, gw_name=gw_name, cluster_arn=cluster_arn) -> None:
            if not _gateway_listed(ecs, gw_name):
                return
            _teardown(lambda: ecs.disassociate_gateway_from_cluster(gateway=gw_arn, cluster=cluster_arn),
                      "GatewayNotFoundException", "ClusterNotFoundException")()
            _until(ctx, lambda: _associated(ecs, gw_arn, cluster_arn), lambda v: not v,
                   "the cluster association to be removed", 600)
            _teardown(lambda: ecs.delete_gateway(gateway=gw_arn), "GatewayNotFoundException")()
            _until(ctx, lambda: _gateway_listed(ecs, gw_name), lambda v: not v, "the gateway to be deleted", 300)

        ctx.on_cleanup(_drop_gateway)

        service_name = ctx.unique_name(f"sim2real-xsvc-gwopt-{leg}-")
        service_arn = ecs.create_service(
            cluster=cluster_arn, serviceName=service_name, taskDefinition=td_arn,
            desiredCount=0, launchType="FARGATE", tags=_ECS_LABEL,
            networkConfiguration={"awsvpcConfiguration": {
                "subnets": subnets[leg], "securityGroups": [groups[f"{leg}-tasks"]], "assignPublicIp": "DISABLED"}},
        )["service"]["serviceArn"]

        def _drop_service(cluster_arn=cluster_arn, service_arn=service_arn) -> None:
            _teardown(lambda: ecs.delete_service(cluster=cluster_arn, service=service_arn, force=True),
                      "ServiceNotFoundException", "ClusterNotFoundException")()
            _until(ctx, lambda: ecs.describe_services(cluster=cluster_arn, services=[service_arn])["services"],
                   lambda s: not s or s[0]["status"] == "INACTIVE", "the service to become INACTIVE", 600)

        ctx.on_cleanup(_drop_service)
        services[leg] = _shaped(
            service_arn,
            rf"arn:{partition}:ecs:{region}:{acct}:service/{re.escape(cluster_name)}/{re.escape(service_name)}",
            "the CreateService ARN")

    def _first_deployment(leg: str) -> str:
        settled = _until(
            ctx, lambda: ecs.describe_services(cluster=clusters[leg], services=[services[leg]])["services"][0],
            lambda s: len(s["deployments"]) == 1 and s["deployments"][0].get("rolloutState") == "COMPLETED",
            f"the {leg} service's first deployment to complete", 600)
        return settled["deployments"][0]["id"]

    def _absent(leg: str) -> dict:
        gw = ecs.describe_gateway(gateway=gateways[leg])["gateway"]["configuration"]["hostSharedAlb"]
        return {
            "currentAlbCount": gw.get("currentAlbCount"),
            "gateway load balancers": _gateway_albs(ecs, gateways[leg]),
            "service routes": _routes(ecs, services[leg]),
            "subnet interfaces": [e["NetworkInterfaceId"] for e in _subnet_enis(ec2, subnets[leg])],
        }

    nothing = {"currentAlbCount": 0, "gateway load balancers": [], "service routes": [], "subnet interfaces": []}

    def _opt_in_and_place(leg: str, first_deployment: str) -> list[dict]:
        ecs.update_service(cluster=clusters[leg], service=services[leg], gatewayConnectors=[{"portName": _PORT}])
        redeployed = ecs.describe_services(cluster=clusters[leg], services=[services[leg]])["services"][0]
        assert redeployed["deployments"][0]["id"] != first_deployment, (
            f"the update that opts the {leg} service in started no new deployment"
        )
        routes = _until(ctx, lambda: _routes(ecs, services[leg]),
                        lambda r: len(r) == 1 and r[0]["status"] in ("ACTIVE", "CREATE_FAILED"),
                        f"the {leg} service's gateway route to settle", _ROUTE_WAIT_S)
        assert routes[0]["status"] == "ACTIVE", f"the {leg} service's gateway route settled as {routes[0]['status']!r}"
        albs = _gateway_albs(ecs, gateways[leg])
        assert len(albs) == 1, f"the {leg} gateway reports {len(albs)} load balancers for its one connected service"
        lb_path = _shaped(albs[0], rf"arn:{partition}:elasticloadbalancing:{region}:{acct}:loadbalancer/app/[^/]+/[0-9a-f]+",
                          f"the {leg} gateway's load balancer ARN").split(":loadbalancer/", 1)[1]
        wanted = f"ELB {lb_path}"
        enis = _until(ctx, lambda: [e for e in _vpc_enis(ec2, vpc_id) if e.get("Description") == wanted],
                      lambda v: {e["SubnetId"] for e in v} >= set(subnets[leg]),
                      f"the {leg} gateway's load balancer interfaces in both of its subnets", 600)
        placed = sorted(e["SubnetId"] for e in enis)
        assert placed == sorted(subnets[leg]), (
            f"the {leg} load balancer's interfaces sit in subnets {placed!r}; expected one in each of "
            f"{sorted(subnets[leg])!r}"
        )
        return enis

    # The control gateway is associated first and its service settled, so its opt-in can start the
    # same moment the held gateway is associated; the control's placement time bounds the hold.
    joined = ecs.associate_gateway_with_cluster(gateway=gateways["ctrl"], cluster=clusters["ctrl"])
    assert joined["status"] == "ACTIVE", f"AssociateGatewayWithCluster answered {joined['status']!r} for the control"
    ctrl_first = _first_deployment("ctrl")

    joined = ecs.associate_gateway_with_cluster(gateway=gateways["held"], cluster=clusters["held"])
    assert joined["status"] == "ACTIVE", f"AssociateGatewayWithCluster answered {joined['status']!r}"
    started = time.monotonic()
    _opt_in_and_place("ctrl", ctrl_first)
    latency = time.monotonic() - started

    # Hold the associated gateway's subnets empty for three times the control's placement time.
    hold_until = started + 3 * latency
    early = _until(ctx, lambda: [e["NetworkInterfaceId"] for e in _subnet_enis(ec2, subnets["held"])],
                   lambda v: bool(v) or time.monotonic() >= hold_until,
                   "the hold on the associated gateway's subnets", 2 * latency + 120)
    assert early == [], (
        f"{len(early)} interfaces appeared in the associated gateway's subnets before any service opted in"
    )
    held = _absent("held")
    assert held == nothing, (
        f"after the association and before any service opts in, the gateway and its subnets read {held!r}"
    )

    _opt_in_and_place("held", _first_deployment("held"))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
