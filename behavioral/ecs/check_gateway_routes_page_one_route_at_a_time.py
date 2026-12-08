"""gateway-routes-page-one-route-at-a-time."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-routes-page-one-route-at-a-time"
GROUP = "pagination"
SERVICES = ["ecs"]

# An AWS-published base image pinned by digest; the services keep zero tasks.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "1b4cbf81f06491f51cddca73e29674e2003430a4a158ed2f40d627c0a9fd95e2"
)
# The actions ECS documents for a host-shared ALB gateway's infrastructure role, granted inline.
_INFRA_POLICY = {'Version': '2012-10-17',
 'Statement': [{'Sid': 'ServiceLinkedRoleCreateOperations',
                'Effect': 'Allow',
                'Action': 'iam:CreateServiceLinkedRole',
                'Resource': 'arn:aws:iam::*:role/aws-service-role/elasticloadbalancing.amazonaws.com/*',
                'Condition': {'StringEquals': {'iam:AWSServiceName': 'elasticloadbalancing.amazonaws.com'}}},
               {'Sid': 'ELBOperations',
                'Effect': 'Allow',
                'Action': ['elasticloadbalancing:CreateListener',
                           'elasticloadbalancing:CreateLoadBalancer',
                           'elasticloadbalancing:CreateRule',
                           'elasticloadbalancing:CreateTargetGroup',
                           'elasticloadbalancing:ModifyTargetGroupAttributes',
                           'elasticloadbalancing:ModifyListener',
                           'elasticloadbalancing:ModifyLoadBalancerAttributes',
                           'elasticloadbalancing:ModifyRule',
                           'elasticloadbalancing:SetRulePriorities',
                           'elasticloadbalancing:AddListenerCertificates',
                           'elasticloadbalancing:RemoveListenerCertificates',
                           'elasticloadbalancing:RegisterTargets',
                           'elasticloadbalancing:DeregisterTargets',
                           'elasticloadbalancing:DeleteTargetGroup',
                           'elasticloadbalancing:DeleteLoadBalancer',
                           'elasticloadbalancing:DeleteRule',
                           'elasticloadbalancing:DeleteListener',
                           'elasticloadbalancing:SetSecurityGroups'],
                'Resource': ['arn:aws:elasticloadbalancing:*:*:loadbalancer/app/*/*',
                             'arn:aws:elasticloadbalancing:*:*:listener/app/*/*/*',
                             'arn:aws:elasticloadbalancing:*:*:listener-rule/app/*/*/*/*',
                             'arn:aws:elasticloadbalancing:*:*:targetgroup/*/*'],
                'Condition': {'StringEquals': {'aws:ResourceTag/AmazonECSManaged': 'true'}}},
               {'Sid': 'TagOnCreateELBResources',
                'Effect': 'Allow',
                'Action': 'elasticloadbalancing:AddTags',
                'Resource': ['arn:aws:elasticloadbalancing:*:*:loadbalancer/app/*/*',
                             'arn:aws:elasticloadbalancing:*:*:listener/app/*/*/*',
                             'arn:aws:elasticloadbalancing:*:*:listener-rule/app/*/*/*/*',
                             'arn:aws:elasticloadbalancing:*:*:targetgroup/*/*'],
                'Condition': {'StringEquals': {'elasticloadbalancing:CreateAction': ['CreateLoadBalancer',
                                                                                     'CreateListener',
                                                                                     'CreateRule',
                                                                                     'CreateTargetGroup']}}},
               {'Sid': 'BlanketAllowCreateSecurityGroupsInVPCs',
                'Effect': 'Allow',
                'Action': 'ec2:CreateSecurityGroup',
                'Resource': 'arn:aws:ec2:*:*:vpc/*'},
               {'Sid': 'CreateSecurityGroupResourcesWithTags',
                'Effect': 'Allow',
                'Action': ['ec2:CreateSecurityGroup',
                           'ec2:AuthorizeSecurityGroupEgress',
                           'ec2:AuthorizeSecurityGroupIngress'],
                'Resource': ['arn:aws:ec2:*:*:security-group/*',
                             'arn:aws:ec2:*:*:security-group-rule/*'],
                'Condition': {'StringEquals': {'aws:RequestTag/AmazonECSManaged': 'true'}}},
               {'Sid': 'ModifySecurityGroupOperations',
                'Effect': 'Allow',
                'Action': ['ec2:AuthorizeSecurityGroupEgress',
                           'ec2:AuthorizeSecurityGroupIngress',
                           'ec2:DeleteSecurityGroup',
                           'ec2:RevokeSecurityGroupEgress',
                           'ec2:RevokeSecurityGroupIngress'],
                'Resource': ['arn:aws:ec2:*:*:security-group/*', 'arn:aws:ec2:*:*:vpc/*'],
                'Condition': {'StringEquals': {'aws:ResourceTag/AmazonECSManaged': 'true'}}},
               {'Sid': 'TagOnCreateEC2Resources',
                'Effect': 'Allow',
                'Action': 'ec2:CreateTags',
                'Resource': ['arn:aws:ec2:*:*:security-group/*',
                             'arn:aws:ec2:*:*:security-group-rule/*'],
                'Condition': {'StringEquals': {'ec2:CreateAction': ['CreateSecurityGroup',
                                                                    'AuthorizeSecurityGroupIngress',
                                                                    'AuthorizeSecurityGroupEgress']}}},
               {'Sid': 'CertificateOperations',
                'Effect': 'Allow',
                'Action': ['acm:AddTagsToCertificate', 'acm:DeleteCertificate'],
                'Resource': 'arn:aws:acm:*:*:certificate/*',
                'Condition': {'StringEquals': {'aws:ResourceTag/AmazonECSManaged': 'true'}}},
               {'Sid': 'CertificateCreateOperations',
                'Effect': 'Allow',
                'Action': ['acm:RequestCertificate'],
                'Resource': 'arn:aws:acm:*:*:certificate/*',
                'Condition': {'StringEquals': {'aws:RequestTag/AmazonECSManaged': 'true'}}},
               {'Sid': 'CertificateReadOperations',
                'Effect': 'Allow',
                'Action': 'acm:DescribeCertificate',
                'Resource': 'arn:aws:acm:*:*:certificate/*'},
               {'Sid': 'WAFAssociationOnALBs',
                'Effect': 'Allow',
                'Action': ['wafv2:AssociateWebACL', 'wafv2:DisassociateWebACL'],
                'Resource': 'arn:aws:wafv2:*:*:regional/webacl/*/*'},
               {'Sid': 'ELBSetWebACLOnALBs',
                'Effect': 'Allow',
                'Action': ['elasticloadbalancing:CreateWebACLAssociation',
                           'elasticloadbalancing:DeleteWebACLAssociation',
                           'elasticloadbalancing:SetWebACL'],
                'Resource': 'arn:aws:elasticloadbalancing:*:*:loadbalancer/app/*/*'},
               {'Sid': 'WAFReadOperations',
                'Effect': 'Allow',
                'Action': ['wafv2:GetWebACL', 'wafv2:GetWebACLForResource'],
                'Resource': 'arn:aws:wafv2:*:*:regional/webacl/*/*'},
               {'Sid': 'ELBGetWebACLOnALBs',
                'Effect': 'Allow',
                'Action': 'elasticloadbalancing:GetLoadBalancerWebACL',
                'Resource': 'arn:aws:elasticloadbalancing:*:*:loadbalancer/app/*/*'},
               {'Sid': 'ELBReadOperations',
                'Effect': 'Allow',
                'Action': ['elasticloadbalancing:DescribeLoadBalancers',
                           'elasticloadbalancing:DescribeTargetGroups',
                           'elasticloadbalancing:DescribeTargetHealth',
                           'elasticloadbalancing:DescribeListeners',
                           'elasticloadbalancing:DescribeRules'],
                'Resource': '*'},
               {'Sid': 'VPCReadOperations',
                'Effect': 'Allow',
                'Action': ['ec2:DescribeSecurityGroups',
                           'ec2:DescribeSecurityGroupRules',
                           'ec2:DescribeSubnets',
                           'ec2:DescribeRouteTables',
                           'ec2:DescribeVpcs'],
                'Resource': '*'}]}


def _keep_gone(undo, *missing: str):
    """Cleanup wrapper: only ``missing`` codes mean the resource is already gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _poll(ctx, read, ok, show, what: str, floor_s: float = 60.0):
    """Read until ``ok`` accepts the value, inside the check's remaining time; on timeout name ``show(value)``."""
    end = time.monotonic() + 900.0
    left = ctx.time_left()
    if left is not None:
        # Leave the teardown room to drain what ECS provisioned.
        end = min(end, time.monotonic() + max(floor_s, left - 420.0))
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what}: not reached in time, last read {show(value)!r}")
        time.sleep(2)


def _settle(read, ok, what: str, span: float = 420.0, step: float = 2.0):
    """Teardown wait: read until ``ok``; raise naming ``what`` so nothing after it deletes the network."""
    end = time.monotonic() + span
    while True:
        value = read()
        if ok(value):
            return
        if time.monotonic() > end:
            raise AssertionError(f"{what} still present after {span:.0f}s: {value!r}")
        time.sleep(step)


def _routes(ecs, gateway: str) -> list:
    found, token = [], None
    while True:
        kw = {"gateway": gateway, "maxResults": 100}
        if token:
            kw["nextToken"] = token
        page = ecs.list_gateway_routes(**kw)
        found += page["gatewayRoutes"]
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListGatewayRoutes with maxResults=1 pages a gateway's two service routes one per page, each
    route naming its gateway, cluster, service and port; a service filter finds its own route, and
    maxResults=101 is refused where 100 lists both.
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    mark = [{"Key": "sim2real", "Value": "gw-routes"}]

    vpc = ec2.create_vpc(
        CidrBlock="10.86.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": mark}]
    )["Vpc"]["VpcId"]
    hold = []  # set when something ECS made may still sit in the network

    def _net(undo, *missing: str):
        def go() -> None:
            if hold:
                raise AssertionError(f"network left in place: {hold[0]}")
            _keep_gone(undo, *missing)()
        return go

    ctx.on_cleanup(_net(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z.get("ZoneType", "availability-zone") == "availability-zone"
    )
    assert len(zones) >= 2, f"an internal load balancer needs two zones; the Region offers {len(zones)}"
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.86.{i + 10}.0/24", AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": mark}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_net(lambda s=sid: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
        subnets.append(sid)
    task_sg = ec2.create_security_group(
        VpcId=vpc, GroupName=ctx.unique_name("sim2real-gw-routes-"),
        Description="service tasks; no ingress of its own",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": mark}],
    )["GroupId"]
    ctx.on_cleanup(_net(lambda: ec2.delete_security_group(GroupId=task_sg), "InvalidGroup.NotFound"))

    def _network_clear() -> None:
        # ECS removes the load balancer and security groups it made in the background; the
        # network is torn down only once none of them remains in the VPC.
        if hold:
            raise AssertionError(f"network left in place: {hold[0]}")
        _guarded(lambda: _settle(
            lambda: [g["GroupId"] for g in ec2.describe_security_groups(
                Filters=[{"Name": "vpc-id", "Values": [vpc]}])["SecurityGroups"]
                if g["GroupName"] != "default" and g["GroupId"] != task_sg],
            lambda left: not left, "ECS-managed security groups in the VPC", span=300.0,
        ))
        _guarded(lambda: _settle(
            lambda: [n["NetworkInterfaceId"] for n in ec2.describe_network_interfaces(
                Filters=[{"Name": "vpc-id", "Values": [vpc]}])["NetworkInterfaces"]],
            lambda left: not left, "network interfaces in the VPC", span=300.0,
        ))

    def _guarded(wait) -> None:
        try:
            wait()
        except Exception as exc:
            hold.append(str(exc)[:200])
            raise

    ctx.on_cleanup(_network_clear)

    role_name = ctx.unique_name("sim2real-gw-routes-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=mark,
    )["Role"]["Arn"]
    ctx.on_cleanup(_keep_gone(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role_name}", "role ARN is not role/<name>"
    iam.put_role_policy(
        RoleName=role_name, PolicyName="gateway-infrastructure",
        PolicyDocument=json.dumps(_INFRA_POLICY),
    )
    ctx.on_cleanup(_keep_gone(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="gateway-infrastructure"),
        "NoSuchEntity",
    ))

    gw_name = ctx.unique_name("sim2real-gw-routes-")
    gateway = None
    for attempt in range(10):
        try:
            gateway = ecs.create_gateway(
                name=gw_name, infrastructureRoleArn=role_arn, deletionProtection=False,
                clientToken=str(uuid.uuid4()),
                configuration={"hostSharedAlb": {
                    "scheme": "internal", "protocol": "HTTPS",
                    "networkConfiguration": {"subnets": subnets},
                }},
                tags=[{"key": "sim2real", "value": "gw-routes"}],
            )
            break
        except ClientError as exc:
            # A new role is assumable only once IAM has propagated it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    gw_arn = gateway["gatewayArn"]
    assert re.fullmatch(
        rf"arn:aws:ecs:{ctx.region}:{ctx.account}:gateway/{gw_name}/[0-9a-f-]{{36}}", gw_arn
    ), "gateway ARN is not gateway/<name>/<uuid>"

    def _drop_gateway() -> None:
        try:
            ecs.delete_gateway(gateway=gw_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "GatewayNotFoundException":
                raise
        _guarded(lambda: _settle(lambda: ecs.list_gateways(names=[gw_name])["gateways"],
                                 lambda g: not g, "the deleted gateway", span=300.0))

    ctx.on_cleanup(_drop_gateway)

    cluster_name = ctx.unique_name("sim2real-gw-routes-")
    cluster = ecs.create_cluster(
        clusterName=cluster_name, tags=[{"key": "sim2real", "value": "gw-routes"}]
    )["cluster"]["clusterArn"]
    ctx.on_cleanup(_keep_gone(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))
    ecs.associate_gateway_with_cluster(gateway=gw_arn, cluster=cluster)
    ctx.on_cleanup(_keep_gone(
        lambda: ecs.disassociate_gateway_from_cluster(gateway=gw_arn, cluster=cluster),
        "GatewayNotFoundException",
    ))

    def _drained() -> None:
        # Deleted services release their routes and ECS then removes the shared load balancer.
        _guarded(lambda: _settle(lambda: _routes(ecs, gw_arn), lambda r: not r,
                                 "gateway routes", span=420.0))
        _guarded(lambda: _settle(
            lambda: ecs.describe_gateway_resources(gateway=gw_arn)["gatewayResources"]
            ["resources"]["hostSharedAlb"],
            lambda albs: not albs, "gateway load balancers", span=420.0,
        ))

    ctx.on_cleanup(_drained)

    taskdef = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-gw-routes-"), networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"], cpu="256", memory="512",
        containerDefinitions=[{
            "name": "site", "image": _IMAGE, "essential": True, "command": ["sleep", "600"],
            "portMappings": [{"name": "site", "containerPort": 8080, "protocol": "tcp",
                              "appProtocol": "http"}],
        }],
        tags=[{"key": "sim2real", "value": "gw-routes"}],
    )["taskDefinition"]["taskDefinitionArn"]

    def _retire_taskdef(arn=taskdef) -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_retire_taskdef)

    services = set()
    for _ in range(2):
        svc_arn = ecs.create_service(
            cluster=cluster, serviceName=ctx.unique_name("sim2real-gw-routes-svc-"),
            taskDefinition=taskdef, desiredCount=0, launchType="FARGATE",
            networkConfiguration={"awsvpcConfiguration": {
                "subnets": subnets, "securityGroups": [task_sg], "assignPublicIp": "DISABLED"}},
            gatewayConnectors=[{"portName": "site"}],
            tags=[{"key": "sim2real", "value": "gw-routes"}],
        )["service"]["serviceArn"]

        def _stop(a=svc_arn) -> None:
            try:
                ecs.delete_service(cluster=cluster, service=a, force=True)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ServiceNotFoundException":
                    raise
                return
            ecs.get_waiter("services_inactive").wait(
                cluster=cluster, services=[a], WaiterConfig={"Delay": 2, "MaxAttempts": 180})

        ctx.on_cleanup(_stop)
        services.add(svc_arn)

    settled = _poll(
        ctx, lambda: _routes(ecs, gw_arn),
        lambda r: {x["serviceArn"] for x in r} >= services
        and all(x["status"] == "ACTIVE" for x in r),
        lambda r: sorted(x["status"] for x in r),
        "both service routes ACTIVE",
    )
    assert len(settled) == 2, f"the gateway lists {len(settled)} routes, expected one per service"

    first = ecs.list_gateway_routes(gateway=gw_arn, maxResults=1)
    assert len(first["gatewayRoutes"]) == 1 and first.get("nextToken"), (
        f"maxResults=1 gave {len(first['gatewayRoutes'])} routes and "
        f"{'a' if first.get('nextToken') else 'no'} nextToken, expected 1 and a token"
    )
    second = ecs.list_gateway_routes(gateway=gw_arn, maxResults=1, nextToken=first["nextToken"])
    assert len(second["gatewayRoutes"]) == 1 and "nextToken" not in second, (
        f"the next page gave {len(second['gatewayRoutes'])} routes and "
        f"{'a' if second.get('nextToken') else 'no'} nextToken, expected 1 and none"
    )
    paged = first["gatewayRoutes"] + second["gatewayRoutes"]
    route_arns = [r["gatewayRouteArn"] for r in paged]
    assert len(set(route_arns)) == 2, "the same route was listed on both pages"
    assert {r["serviceArn"] for r in paged} == services, (
        "the two pages did not cover exactly the two connected services"
    )
    for r in paged:
        assert r["gatewayArn"] == gw_arn and r["clusterArn"] == cluster, (
            "a paged route names another gateway or cluster"
        )
        assert r["serviceContainerPortName"] == "site", (
            f"a route carries port name {r['serviceContainerPortName']!r}, expected 'site'"
        )
        assert re.fullmatch(
            rf"arn:aws:ecs:{ctx.region}:{ctx.account}:gateway-route/{gw_name}/[^/]+/[^/]+",
            r["gatewayRouteArn"],
        ), "a route ARN is not gateway-route/<gateway>/<id>/<id>"
        own = ecs.list_gateway_routes(gateway=gw_arn, cluster=cluster, service=r["serviceArn"])
        assert [x["gatewayRouteArn"] for x in own["gatewayRoutes"]] == [r["gatewayRouteArn"]], (
            f"filtering by one service returned {len(own['gatewayRoutes'])} routes, expected its 1"
        )

    whole = ecs.list_gateway_routes(gateway=gw_arn, maxResults=100)
    assert {x["gatewayRouteArn"] for x in whole["gatewayRoutes"]} == set(route_arns), (
        f"maxResults=100 listed {len(whole['gatewayRoutes'])} routes, expected the 2 paged ones"
    )
    try:
        over = ecs.list_gateway_routes(gateway=gw_arn, maxResults=101)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"maxResults=101 was accepted with {len(over['gatewayRoutes'])} routes")
    assert got == ("ClientException", "maxResults must be between 1 and 100"), (
        f"maxResults=101 was refused as {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
