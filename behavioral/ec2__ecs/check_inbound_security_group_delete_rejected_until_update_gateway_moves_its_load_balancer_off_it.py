"""inbound-security-group-delete-rejected-until-update-gateway-moves-its-load-balancer-off-it."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "inbound-security-group-delete-rejected-until-update-gateway-moves-its-load-balancer-off-it"
GROUP = "gateway-ingress"
SERVICES = ["ec2", "ecs"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_ECS_LABEL = [{"key": "sim2real", "value": CHECK}]
_VPC_CIDR = "10.72.0.0/16"
_SUBNET_CIDRS = ("10.72.10.0/24", "10.72.20.0/24")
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
        pause = min(pause * 1.5, 15.0)


def _id_shaped(value, prefix: str, what: str) -> str:
    """Return ``value`` once it is ``<prefix>-`` and the 8 or 17 hex digits EC2 documents."""
    assert isinstance(value, str) and re.fullmatch(rf"{prefix}-[0-9a-f]{{8}}(?:[0-9a-f]{{9}})?", value), (
        f"{what} has another shape: {value!r}"
    )
    return value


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


def _alb_view(ecs, gateway_arn: str) -> tuple[str, str | None]:
    gw = ecs.describe_gateway(gateway=gateway_arn)["gateway"]
    net = gw["configuration"]["hostSharedAlb"].get("networkConfiguration") or {}
    return gw["status"], net.get("inboundSecurityGroup")


def _missing_group_error(ec2, group_id: str) -> tuple[str, str]:
    """The refusal DescribeSecurityGroups answers for a deleted group; a read that finds it raises."""
    try:
        found = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the deleted group still reads {found!r}")


def _delete_error(ec2, group_id: str) -> tuple[str, str]:
    """The refusal DeleteSecurityGroup answers; an accepted delete raises."""
    try:
        ec2.delete_security_group(GroupId=group_id)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("DeleteSecurityGroup accepted a group the gateway's load balancer still uses")


def _gateway_listed(ecs, name: str) -> bool:
    return bool(ecs.list_gateways(names=[name]).get("gateways"))


def _associated(ecs, gateway_arn: str, cluster_arn: str) -> bool:
    page = ecs.list_gateway_cluster_associations(gateway=gateway_arn, cluster=cluster_arn,
                                                 status=["ACTIVE", "DISASSOCIATING"])
    return bool(page.get("gatewayClusterAssociations"))


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A security group in use as a gateway's inbound group cannot be deleted while its load balancer
    holds it; UpdateGateway to another group reaches UPDATE_COMPLETE, moves the interfaces, frees it.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/gateway-managing.html
    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/deleting-security-groups.html
    """
    ec2, ecs, iam = ctx.client("ec2"), ctx.client("ecs"), ctx.client("iam")

    role = ctx.unique_name("sim2real-xsvc-gwopt-")[:64]
    role_arn = iam.create_role(
        RoleName=role, Tags=_LABEL,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"}, "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    assert role_arn.endswith(f":role/{role}"), f"CreateRole answered an ARN of another shape: {role_arn!r}"
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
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
    _id_shaped(vpc_id, "vpc", "the CreateVpc id")
    subnets = []
    for cidr, zone in zip(_SUBNET_CIDRS, _two_zones(ec2)):
        sid = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=cidr, AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": _LABEL}])["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
        subnets.append(_id_shaped(sid, "subnet", "a CreateSubnet id"))
    groups = {}
    for purpose in ("edge", "edge-next", "tasks"):
        gid = ec2.create_security_group(
            GroupName=ctx.unique_name(f"sim2real-xsvc-gwopt-{purpose}-"), VpcId=vpc_id,
            Description=f"sim2real gateway {purpose}",
            TagSpecifications=[{"ResourceType": "security-group", "Tags": _LABEL}])["GroupId"]
        ctx.on_cleanup(_teardown(lambda g=gid: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound"))
        groups[purpose] = _id_shaped(gid, "sg", f"the CreateSecurityGroup id of the {purpose} group")

    def _drain() -> None:
        # The gateway removes its load balancer and the service's group after its own delete.
        _until(ctx, lambda: [e["NetworkInterfaceId"] for e in _vpc_enis(ec2, vpc_id)], lambda v: not v,
               "the VPC's network interfaces to be released", _DRAIN_WAIT_S)
        _until(ctx, lambda: _foreign_groups(ec2, vpc_id, set(groups.values())), lambda v: not v,
               "the gateway-made security groups to be removed", _DRAIN_WAIT_S)

    ctx.on_cleanup(_drain)

    cluster_name = ctx.unique_name("sim2real-xsvc-gwopt-")
    cluster_arn = ecs.create_cluster(clusterName=cluster_name, tags=_ECS_LABEL)["cluster"]["clusterArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster_arn), "ClusterNotFoundException"))
    arn_head = f"arn:{re.escape(role_arn.split(':')[1])}:ecs:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
    assert re.fullmatch(rf"{arn_head}:cluster/{re.escape(cluster_name)}", cluster_arn), (
        f"CreateCluster answered an ARN of another shape: {cluster_arn!r}"
    )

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

    gw_name = ctx.unique_name("sim2real-xsvc-gwopt-")
    token = str(uuid.uuid4())
    gw_arn = None
    for attempt in range(10):
        try:
            gw_arn = ecs.create_gateway(
                name=gw_name, infrastructureRoleArn=role_arn, clientToken=token, deletionProtection=False,
                configuration={"hostSharedAlb": {
                    "scheme": "internal", "maxAlbCount": 2,
                    "networkConfiguration": {"subnets": subnets, "inboundSecurityGroup": groups["edge"],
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
    partition = role_arn.split(":")[1]
    assert gw_arn and gw_arn.startswith(f"arn:{partition}:ecs:{ctx.region}:{ctx.account}:gateway/"), (
        f"CreateGateway answered an ARN of another shape: {gw_arn!r}"
    )

    def _drop_gateway() -> None:
        if not _gateway_listed(ecs, gw_name):
            return
        _teardown(lambda: ecs.disassociate_gateway_from_cluster(gateway=gw_arn, cluster=cluster_arn),
                  "GatewayNotFoundException", "ClusterNotFoundException")()
        _until(ctx, lambda: _associated(ecs, gw_arn, cluster_arn), lambda v: not v,
               "the cluster association to be removed", 600)
        _teardown(lambda: ecs.delete_gateway(gateway=gw_arn), "GatewayNotFoundException")()
        _until(ctx, lambda: _gateway_listed(ecs, gw_name), lambda v: not v, "the gateway to be deleted", 300)

    ctx.on_cleanup(_drop_gateway)

    joined = ecs.associate_gateway_with_cluster(gateway=gw_arn, cluster=cluster_arn)
    assert joined["status"] == "ACTIVE", f"AssociateGatewayWithCluster answered {joined['status']!r}"

    service_name = ctx.unique_name("sim2real-xsvc-gwsg-")
    service_arn = ecs.create_service(
        cluster=cluster_arn, serviceName=service_name, taskDefinition=td_arn,
        desiredCount=0, launchType="FARGATE", tags=_ECS_LABEL, gatewayConnectors=[{"portName": _PORT}],
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": subnets, "securityGroups": [groups["tasks"]], "assignPublicIp": "DISABLED"}},
    )["service"]["serviceArn"]

    def _drop_service() -> None:
        _teardown(lambda: ecs.delete_service(cluster=cluster_arn, service=service_arn, force=True),
                  "ServiceNotFoundException", "ClusterNotFoundException")()
        _until(ctx, lambda: ecs.describe_services(cluster=cluster_arn, services=[service_arn])["services"],
               lambda s: not s or s[0]["status"] == "INACTIVE", "the service to become INACTIVE", 600)

    ctx.on_cleanup(_drop_service)
    assert re.fullmatch(rf"{arn_head}:service/{re.escape(cluster_name)}/{re.escape(service_name)}", service_arn), (
        f"CreateService answered an ARN of another shape: {service_arn!r}"
    )

    routes = _until(ctx, lambda: _routes(ecs, service_arn),
                    lambda r: len(r) == 1 and r[0]["status"] in ("ACTIVE", "CREATE_FAILED"),
                    "the service's gateway route to settle", _ROUTE_WAIT_S)
    assert routes[0]["status"] == "ACTIVE", f"the service's gateway route settled as {routes[0]['status']!r}"
    albs = _gateway_albs(ecs, gw_arn)
    assert len(albs) == 1, f"the gateway reports {len(albs)} load balancers for its one connected service"
    marker = albs[0].split(":loadbalancer/", 1)[-1]
    assert marker.startswith("app/") and marker.count("/") == 2, f"unexpected load balancer ARN shape {albs[0]!r}"
    wanted = f"ELB {marker}"

    def _alb_groups() -> list[list[str]]:
        enis = [e for e in _vpc_enis(ec2, vpc_id) if e.get("Description") == wanted]
        return sorted(sorted(g["GroupId"] for g in e["Groups"]) for e in enis)

    before = _until(ctx, _alb_groups, lambda v: len(v) == len(subnets) and all(groups["edge"] in g for g in v),
                    "the load balancer's interfaces to carry the inbound group", 600)
    assert all(groups["edge-next"] not in g for g in before), (
        f"the load balancer's interfaces already carry the unused group: {before!r}"
    )

    got = _delete_error(ec2, groups["edge"])
    assert got == ("DependencyViolation", f"resource {groups['edge']} has a dependent object"), (
        f"deleting the inbound group in use answered {got!r}"
    )
    still = ec2.describe_security_groups(GroupIds=[groups["edge"]])["SecurityGroups"]
    assert [g["GroupId"] for g in still] == [groups["edge"]], f"the refused group reads {still!r}"

    reply = ecs.update_gateway(
        gateway=gw_arn, infrastructureRoleArn=role_arn, deletionProtection=False,
        configuration={"hostSharedAlb": {
            "maxAlbCount": 2, "networkConfiguration": {"inboundSecurityGroup": groups["edge-next"]}}},
    )
    assert reply["gatewayArn"] == gw_arn, "UpdateGateway answered for another gateway"
    status, inbound = _until(
        ctx, lambda: _alb_view(ecs, gw_arn),
        lambda v: v[0] == "UPDATE_FAILED" or (v[0] == "UPDATE_COMPLETE" and v[1] == groups["edge-next"]),
        "the gateway update to finish with the new inbound group", 900)
    if status != "UPDATE_COMPLETE":
        failures = ecs.describe_gateway(gateway=gw_arn)["gateway"].get("failures", [])
        raise AssertionError(f"the update settled as {status!r}; failures "
                             f"{[[e.get('code') for e in f.get('errors', [])] for f in failures]!r}")

    after = _until(ctx, _alb_groups,
                   lambda v: len(v) == len(subnets) and all(groups["edge-next"] in g and groups["edge"] not in g
                                                           for g in v),
                   "the load balancer's interfaces to move to the new inbound group", 600)
    assert len(after) == len(subnets), f"the load balancer has {len(after)} interfaces after the update"

    freed = None
    for attempt in range(10):
        try:
            ec2.delete_security_group(GroupId=groups["edge"])
            freed = True
            break
        except ClientError as exc:
            # A rule the gateway kept on another group can still name the old one briefly.
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 30))
    assert freed, "the old inbound group was never released"
    gone = _missing_group_error(ec2, groups["edge"])
    assert gone == ("InvalidGroup.NotFound", f"The security group '{groups['edge']}' does not exist"), (
        f"reading the released inbound group answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
