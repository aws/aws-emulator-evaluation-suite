"""blue-green-advanced-configuration-without-role-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "blue-green-advanced-configuration-without-role-rejected"
GROUP = "blue-green"
SERVICES = ["ecs", "elbv2"]

# The AWS-published Amazon Linux 2023 image index, pinned by digest; the services keep zero tasks.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_PORT = 80


def _gone(fn, *codes):
    """A cleanup running ``fn()`` that treats only the resource's own not-found codes as done."""

    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _poll(read, done, budget_s, what):
    """Read until ``done(value)``; raise naming the last value when ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget_s}s")
        time.sleep(2)
        value = read()
    return value


def _delete_when_free(ec2, delete, filter_name, resource_id, budget_s=600):
    """Wait until no network interface holds ``resource_id``, then delete it."""
    _poll(
        lambda: ec2.describe_network_interfaces(
            Filters=[{"Name": filter_name, "Values": [resource_id]}]
        )["NetworkInterfaces"],
        lambda enis: not enis,
        budget_s,
        f"network interfaces still using {filter_name}",
    )
    delay = 2
    for attempt in range(8):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30)


def _network(ctx, ec2, base):
    """A two-zone VPC and one security group; returns the VPC, subnet and group ids."""
    tag = [{"Key": "sim2real", "Value": CHECK}]
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"the load balancer needs two zones; the region offers {zones!r}"
    vpc = ec2.create_vpc(
        CidrBlock="10.62.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sn = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.62.{i + 1}.0/24", AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(
            lambda s=sn: _delete_when_free(ec2, lambda: ec2.delete_subnet(SubnetId=s), "subnet-id", s)
        )
        subnets.append(sn)
    sg = ec2.create_security_group(
        GroupName=f"{base}-sg", Description="sim2real blue/green service", VpcId=vpc,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag}],
    )["GroupId"]
    ctx.on_cleanup(
        lambda: _delete_when_free(ec2, lambda: ec2.delete_security_group(GroupId=sg), "group-id", sg)
    )
    return vpc, subnets, sg


def _elb_role(ctx, iam):
    """A role ECS assumes to move listener rule weights, granted inline on this account's ELB ARNs."""
    name = ctx.unique_name("sim2real-xsvc-bg-")
    trust = (
        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow",'
        '"Principal":{"Service":"ecs.amazonaws.com"},"Action":"sts:AssumeRole"}]}'
    )
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=trust, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    elb = f"arn:aws:elasticloadbalancing:{ctx.region}:{ctx.account}"
    policy = (
        '{"Version":"2012-10-17","Statement":['
        '{"Effect":"Allow","Action":["elasticloadbalancing:DescribeListeners",'
        '"elasticloadbalancing:DescribeRules","elasticloadbalancing:DescribeTargetGroups",'
        '"elasticloadbalancing:DescribeTargetHealth"],"Resource":"*"},'
        '{"Effect":"Allow","Action":["elasticloadbalancing:RegisterTargets",'
        f'"elasticloadbalancing:DeregisterTargets"],"Resource":"{elb}:targetgroup/*/*"}},'
        '{"Effect":"Allow","Action":"elasticloadbalancing:ModifyListener",'
        f'"Resource":"{elb}:listener/app/*/*/*"}},'
        '{"Effect":"Allow","Action":"elasticloadbalancing:ModifyRule",'
        f'"Resource":"{elb}:listener-rule/app/*/*/*/*"}}]}}'
    )
    iam.put_role_policy(RoleName=name, PolicyName="elb-traffic-shift", PolicyDocument=policy)
    ctx.on_cleanup(
        _gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="elb-traffic-shift"), "NoSuchEntity")
    )
    return arn


def _target_group(ctx, elbv2, name, vpc):
    arn = elbv2.create_target_group(
        Name=name, Protocol="HTTP", Port=_PORT, VpcId=vpc, TargetType="ip",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TargetGroups"][0]["TargetGroupArn"]

    def _delete():
        delay = 2
        for attempt in range(8):
            try:
                elbv2.delete_target_group(TargetGroupArn=arn)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "TargetGroupNotFound":
                    return
                if code != "ResourceInUse" or attempt == 7:
                    raise
            time.sleep(delay)
            delay = min(delay * 2, 30)

    ctx.on_cleanup(_delete)
    return arn


def _delete_service(ecs, cluster, service):
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ServiceNotFoundException", "ClusterNotFoundException"):
            return
        raise
    _poll(
        lambda: ecs.describe_services(cluster=cluster, services=[service])["services"],
        lambda s: not s or s[0]["status"] == "INACTIVE",
        600,
        "service deletion",
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A blue/green service whose load balancer advancedConfiguration names no roleArn is refused and
    not created; the same request carrying the role creates the service with that configuration.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/alb-resources-for-blue-green.html
    """
    ec2, elbv2 = ctx.client("ec2"), ctx.client("elbv2")
    ecs, iam = ctx.client("ecs"), ctx.client("iam")
    base = ctx.unique_name("sim2real-xsvc-")

    role_arn = _elb_role(ctx, iam)
    vpc, subnets, sg = _network(ctx, ec2, base)
    blue_tg = _target_group(ctx, elbv2, f"{base}-b", vpc)
    green_tg = _target_group(ctx, elbv2, f"{base}-g", vpc)
    lb_arn = elbv2.create_load_balancer(
        Name=base, Subnets=subnets, SecurityGroups=[sg], Scheme="internal",
        Type="application", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["LoadBalancers"][0]["LoadBalancerArn"]

    def _delete_lb():
        try:
            elbv2.delete_load_balancer(LoadBalancerArn=lb_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return
            raise

        def _present():
            try:
                return bool(elbv2.describe_load_balancers(LoadBalancerArns=[lb_arn])["LoadBalancers"])
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                    return False
                raise

        _poll(_present, lambda p: not p, 300, "load balancer deletion")

    ctx.on_cleanup(_delete_lb)
    listener = elbv2.create_listener(
        LoadBalancerArn=lb_arn, Protocol="HTTP", Port=_PORT,
        DefaultActions=[{"Type": "fixed-response", "FixedResponseConfig": {
            "StatusCode": "404", "ContentType": "text/plain", "MessageBody": "no rule"}}],
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(_gone(lambda: elbv2.delete_listener(ListenerArn=listener), "ListenerNotFound"))
    prod_rule = elbv2.create_rule(
        ListenerArn=listener, Priority=1,
        Conditions=[{"Field": "path-pattern", "Values": ["/*"]}],
        Actions=[{"Type": "forward", "ForwardConfig": {"TargetGroups": [
            {"TargetGroupArn": blue_tg, "Weight": 1},
            {"TargetGroupArn": green_tg, "Weight": 0},
        ]}}],
    )["Rules"][0]["RuleArn"]
    ctx.on_cleanup(_gone(lambda: elbv2.delete_rule(RuleArn=prod_rule), "RuleNotFound"))

    cluster = ecs.create_cluster(
        clusterName=base, tags=[{"key": "sim2real", "value": CHECK}]
    )["cluster"]["clusterArn"]
    ctx.on_cleanup(_gone(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))
    td = ecs.register_task_definition(
        family=f"{base}-web", networkMode="awsvpc", requiresCompatibilities=["FARGATE"],
        cpu="256", memory="512",
        containerDefinitions=[{"name": "web", "image": _IMAGE, "essential": True,
                               "command": ["sleep", "infinity"],
                               "portMappings": [{"containerPort": _PORT, "protocol": "tcp"}]}],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]

    def _drop_td():
        ecs.deregister_task_definition(taskDefinition=td)
        ecs.delete_task_definitions(taskDefinitions=[td])

    ctx.on_cleanup(_drop_td)

    def _request(name, advanced):
        return dict(
            cluster=cluster, serviceName=name, taskDefinition=td, desiredCount=0,
            launchType="FARGATE", deploymentController={"type": "ECS"},
            networkConfiguration={"awsvpcConfiguration": {
                "subnets": subnets, "securityGroups": [sg], "assignPublicIp": "DISABLED"}},
            deploymentConfiguration={"strategy": "BLUE_GREEN", "bakeTimeInMinutes": 0},
            loadBalancers=[{"targetGroupArn": blue_tg, "containerName": "web",
                            "containerPort": _PORT, "advancedConfiguration": advanced}],
            tags=[{"key": "sim2real", "value": CHECK}],
        )

    full = {"alternateTargetGroupArn": green_tg, "productionListenerRule": prod_rule,
            "roleArn": role_arn}
    no_role = {k: v for k, v in full.items() if k != "roleArn"}

    refused_name = f"{base}-norole"
    ctx.on_cleanup(lambda: _delete_service(ecs, cluster, refused_name))
    got = _refusal(lambda: ecs.create_service(**_request(refused_name, no_role)))
    assert got == (
        "ClientException", f"roleArn is required but was blank for {blue_tg}"
    ), (
        f"a blue/green load balancer without roleArn was refused with {got!r}"
    )
    absent = ecs.describe_services(cluster=cluster, services=[refused_name])
    assert not absent["services"] and [f["reason"] for f in absent["failures"]] == ["MISSING"], (
        f"the refused service is visible: {absent['services']!r} {absent['failures']!r}"
    )

    created_name = f"{base}-role"
    ctx.on_cleanup(lambda: _delete_service(ecs, cluster, created_name))
    # The new role may not be assumable yet; ECS refuses the create until it is.
    delay = 2
    for attempt in range(10):
        try:
            ecs.create_service(**_request(created_name, full))
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20)
    svc = ecs.describe_services(cluster=cluster, services=[created_name])["services"]
    assert len(svc) == 1 and svc[0]["status"] == "ACTIVE", f"the control service reads {svc!r}"
    lbs = svc[0]["loadBalancers"]
    assert len(lbs) == 1 and lbs[0]["advancedConfiguration"] == full, (
        f"the control service's load balancer reads {lbs!r}, expected the sent advancedConfiguration"
    )
    assert svc[0]["deploymentConfiguration"]["strategy"] == "BLUE_GREEN", (
        f"the control service's strategy is {svc[0]['deploymentConfiguration']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
