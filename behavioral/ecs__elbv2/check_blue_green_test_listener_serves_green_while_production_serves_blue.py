"""blue-green-test-listener-serves-green-while-production-serves-blue."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "blue-green-test-listener-serves-green-while-production-serves-blue"
GROUP = "blue-green"
SERVICES = ["ecs", "elbv2"]

# The AWS-published Amazon Linux 2023 image index, pinned by digest; the containers only run its python3.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_BUDGET_S = 1700
_PORT = 80
_TEST_PORT = 8080
_TERMINAL = ("SUCCESSFUL", "STOPPED", "ROLLBACK_SUCCESSFUL", "ROLLBACK_FAILED")

# Runs inside the VPC: classifies what each listener serves (1 blue, 2 green, 3 other, 4 no
# answer) and reports production in the tens digit of its exit code, test in the units digit.
_PROBE = (
    "import sys, time, urllib.request\n"
    "def kind(url, blue, green):\n"
    "    for _ in range(8):\n"
    "        try:\n"
    "            body = urllib.request.urlopen(url, timeout=5).read().decode().strip()\n"
    "        except Exception:\n"
    "            time.sleep(2)\n"
    "            continue\n"
    "        return 1 if body == blue else 2 if body == green else 3\n"
    "    return 4\n"
    "host, blue, green = sys.argv[1:4]\n"
    f"prod = kind('http://%s:{_PORT}/' % host, blue, green)\n"
    f"test = kind('http://%s:{_TEST_PORT}/' % host, blue, green)\n"
    "sys.exit(10 * prod + test)\n"
)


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


def _poll(read, done, budget_s, what, explain=None):
    """Read until ``done(value)``; raise naming the last value when ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            extra = f"; {explain()}" if explain else ""
            raise AssertionError(f"{what}: still {value!r} after {budget_s}s{extra}")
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


def _network(ctx, ec2):
    """A two-zone VPC with internet egress for image pulls; returns its id and subnet ids."""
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
        CidrBlock="10.61.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    igw = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": tag}]
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(
        _gone(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw), "InvalidInternetGatewayID.NotFound")
    )
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(
        _gone(
            lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc),
            "Gateway.NotAttached",
            "InvalidInternetGatewayID.NotFound",
        )
    )
    rt = ec2.create_route_table(
        VpcId=vpc, TagSpecifications=[{"ResourceType": "route-table", "Tags": tag}]
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_gone(lambda: ec2.delete_route_table(RouteTableId=rt), "InvalidRouteTableID.NotFound"))
    ec2.create_route(RouteTableId=rt, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sn = ec2.create_subnet(
            VpcId=vpc,
            CidrBlock=f"10.61.{i + 1}.0/24",
            AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(
            lambda s=sn: _delete_when_free(
                ec2, lambda: ec2.delete_subnet(SubnetId=s), "subnet-id", s
            )
        )
        assoc = ec2.associate_route_table(RouteTableId=rt, SubnetId=sn)["AssociationId"]
        ctx.on_cleanup(
            _gone(
                lambda a=assoc: ec2.disassociate_route_table(AssociationId=a),
                "InvalidAssociationID.NotFound",
            )
        )
        subnets.append(sn)
    return vpc, subnets


def _security_group(ctx, ec2, vpc, name):
    sg = ec2.create_security_group(
        GroupName=name,
        Description="sim2real blue/green listener traffic",
        VpcId=vpc,
        TagSpecifications=[
            {"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    )["GroupId"]
    ctx.on_cleanup(
        lambda: _delete_when_free(
            ec2, lambda: ec2.delete_security_group(GroupId=sg), "group-id", sg
        )
    )
    return sg


def _allow(ctx, ec2, sg, source_sg, port):
    perm = [{"IpProtocol": "tcp", "FromPort": port, "ToPort": port,
             "UserIdGroupPairs": [{"GroupId": source_sg}]}]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=perm)
    ctx.on_cleanup(
        _gone(
            lambda: ec2.revoke_security_group_ingress(GroupId=sg, IpPermissions=perm),
            "InvalidPermission.NotFound",
            "InvalidGroup.NotFound",
        )
    )


def _elb_role(ctx, iam):
    """A role ECS assumes to move listener rule weights, granted inline on this account's ELB ARNs."""
    name = ctx.unique_name("sim2real-xsvc-bg-")
    trust = (
        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow",'
        '"Principal":{"Service":"ecs.amazonaws.com"},"Action":"sts:AssumeRole"}]}'
    )
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=trust,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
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
        HealthCheckPath="/", HealthCheckIntervalSeconds=5, HealthCheckTimeoutSeconds=4,
        HealthyThresholdCount=2, UnhealthyThresholdCount=2,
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
    elbv2.modify_target_group_attributes(
        TargetGroupArn=arn,
        Attributes=[{"Key": "deregistration_delay.timeout_seconds", "Value": "5"}],
    )
    return arn


def _listener_rule(ctx, elbv2, lb, port, blue_tg, green_tg):
    """A listener on ``port`` whose one rule forwards to blue at weight 1 and green at weight 0."""
    listener = elbv2.create_listener(
        LoadBalancerArn=lb, Protocol="HTTP", Port=port,
        DefaultActions=[{"Type": "fixed-response", "FixedResponseConfig": {
            "StatusCode": "404", "ContentType": "text/plain", "MessageBody": "no rule"}}],
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(_gone(lambda: elbv2.delete_listener(ListenerArn=listener), "ListenerNotFound"))
    rule = elbv2.create_rule(
        ListenerArn=listener, Priority=1,
        Conditions=[{"Field": "path-pattern", "Values": ["/*"]}],
        Actions=[{"Type": "forward", "ForwardConfig": {"TargetGroups": [
            {"TargetGroupArn": blue_tg, "Weight": 1},
            {"TargetGroupArn": green_tg, "Weight": 0},
        ]}}],
    )["Rules"][0]["RuleArn"]
    ctx.on_cleanup(_gone(lambda: elbv2.delete_rule(RuleArn=rule), "RuleNotFound"))
    return rule


def _register(ctx, ecs, family, container, command, port=None):
    spec = {"name": container, "image": _IMAGE, "essential": True, "command": command}
    if port:
        spec["portMappings"] = [{"containerPort": port, "protocol": "tcp"}]
    arn = ecs.register_task_definition(
        family=family, networkMode="awsvpc", requiresCompatibilities=["FARGATE"],
        cpu="256", memory="512", containerDefinitions=[spec],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]

    def _drop():
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_drop)
    return arn


def _server(token):
    return ["sh", "-c", f"mkdir -p /srv/www && printf %s {token} > /srv/www/index.html"
            f" && cd /srv/www && exec python3 -m http.server {_PORT}"]


def _probe(ctx, ecs, cluster, probe_td, network, host, blue, green):
    """Run the in-VPC probe task to completion and return its exit code."""
    task = ecs.run_task(
        cluster=cluster, taskDefinition=probe_td, launchType="FARGATE", count=1,
        networkConfiguration=network,
        overrides={"containerOverrides": [
            {"name": "probe", "command": ["python3", "-c", _PROBE, host, blue, green]}]},
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    assert task["tasks"], f"the probe task did not start: {task.get('failures')!r}"
    arn = task["tasks"][0]["taskArn"]
    ctx.on_cleanup(lambda: ecs.stop_task(cluster=cluster, task=arn, reason="sim2real cleanup"))
    stopped = _poll(
        lambda: ecs.describe_tasks(cluster=cluster, tasks=[arn])["tasks"][0],
        lambda t: t["lastStatus"] == "STOPPED",
        min(420, max(60, (ctx.time_left() or _BUDGET_S) - 300)),
        "probe task",
    )
    code = stopped["containers"][0].get("exitCode")
    assert code is not None, (
        f"the probe task stopped without an exit code: {stopped.get('stoppedReason')!r}"
    )
    return code


def _story(ecs, cluster, service):
    """The service's latest events and stopped-task reasons, for a failure message."""
    svc = ecs.describe_services(cluster=cluster, services=[service])["services"]
    events = [e["message"] for e in svc[0]["events"][:4]] if svc else []
    stopped = ecs.list_tasks(cluster=cluster, serviceName=service, desiredStatus="STOPPED")["taskArns"]
    tasks = ecs.describe_tasks(cluster=cluster, tasks=stopped[:3])["tasks"] if stopped else []
    return f"events {events!r}; stopped tasks {[t.get('stoppedReason') for t in tasks]!r}"


def _deployments(ecs, cluster, service):
    return ecs.list_service_deployments(cluster=cluster, service=service)["serviceDeployments"]


def _describe(ecs, arn):
    return ecs.describe_service_deployments(serviceDeploymentArns=[arn])["serviceDeployments"][0]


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


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """While an ECS blue/green deployment holds after the test traffic shift, the ALB's test listener
    serves the green revision and its production listener still serves blue; once the deployment
    completes, production serves green.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/alb-resources-for-blue-green.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/deployment-lifecycle-hooks.html
    """
    ec2, elbv2 = ctx.client("ec2"), ctx.client("elbv2")
    ecs, iam = ctx.client("ecs"), ctx.client("iam")
    base = ctx.unique_name("sim2real-xsvc-")
    blue_token, green_token = f"blue-{base[-12:]}", f"green-{base[-12:]}"

    role_arn = _elb_role(ctx, iam)
    vpc, subnets = _network(ctx, ec2)
    lb_sg = _security_group(ctx, ec2, vpc, f"{base}-lb")
    task_sg = _security_group(ctx, ec2, vpc, f"{base}-task")
    _allow(ctx, ec2, lb_sg, task_sg, _PORT)
    _allow(ctx, ec2, lb_sg, task_sg, _TEST_PORT)
    _allow(ctx, ec2, task_sg, lb_sg, _PORT)

    blue_tg = _target_group(ctx, elbv2, f"{base}-b", vpc)
    green_tg = _target_group(ctx, elbv2, f"{base}-g", vpc)
    lb = elbv2.create_load_balancer(
        Name=base, Subnets=subnets, SecurityGroups=[lb_sg], Scheme="internal",
        Type="application", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["LoadBalancers"][0]
    lb_arn, host = lb["LoadBalancerArn"], lb["DNSName"]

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
    prod_rule = _listener_rule(ctx, elbv2, lb_arn, _PORT, blue_tg, green_tg)
    test_rule = _listener_rule(ctx, elbv2, lb_arn, _TEST_PORT, blue_tg, green_tg)
    state = _poll(
        lambda: elbv2.describe_load_balancers(LoadBalancerArns=[lb_arn])["LoadBalancers"][0]["State"]["Code"],
        lambda s: s in ("active", "failed"),
        600,
        "load balancer state",
    )
    assert state == "active", f"the load balancer reached {state!r}, expected 'active'"

    cluster = ecs.create_cluster(
        clusterName=base, tags=[{"key": "sim2real", "value": CHECK}]
    )["cluster"]["clusterArn"]
    ctx.on_cleanup(_gone(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))
    blue_td = _register(ctx, ecs, f"{base}-web", "web", _server(blue_token), _PORT)
    green_td = _register(ctx, ecs, f"{base}-web", "web", _server(green_token), _PORT)
    probe_td = _register(ctx, ecs, f"{base}-probe", "probe", ["true"])
    network = {"awsvpcConfiguration": {
        "subnets": subnets, "securityGroups": [task_sg], "assignPublicIp": "ENABLED"}}

    service = f"{base}-svc"
    request = dict(
        cluster=cluster, serviceName=service, taskDefinition=blue_td, desiredCount=1,
        launchType="FARGATE", networkConfiguration=network,
        deploymentController={"type": "ECS"},
        deploymentConfiguration={"strategy": "BLUE_GREEN", "maximumPercent": 200,
                                 "minimumHealthyPercent": 100, "bakeTimeInMinutes": 0},
        loadBalancers=[{
            "targetGroupArn": blue_tg, "containerName": "web", "containerPort": _PORT,
            "advancedConfiguration": {
                "alternateTargetGroupArn": green_tg, "productionListenerRule": prod_rule,
                "testListenerRule": test_rule, "roleArn": role_arn},
        }],
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    # The new role may not be assumable yet; ECS refuses the create until it is.
    delay = 2
    for attempt in range(10):
        try:
            ecs.create_service(**request)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20)
    ctx.on_cleanup(lambda: _delete_service(ecs, cluster, service))

    first = _poll(
        lambda: _deployments(ecs, cluster, service),
        lambda d: bool(d) and d[0]["status"] in _TERMINAL,
        900,
        "first deployment",
        lambda: _story(ecs, cluster, service),
    )[0]
    assert first["status"] == "SUCCESSFUL", f"the blue deployment ended {first['status']!r}"

    ecs.update_service(
        cluster=cluster, service=service, taskDefinition=green_td,
        deploymentConfiguration={
            "strategy": "BLUE_GREEN", "maximumPercent": 200, "minimumHealthyPercent": 100,
            "bakeTimeInMinutes": 0,
            "lifecycleHooks": [{
                "targetType": "PAUSE", "lifecycleStages": ["POST_TEST_TRAFFIC_SHIFT"],
                "timeoutConfiguration": {"timeoutInMinutes": 30, "action": "ROLLBACK"},
            }],
        },
    )
    second_arn = _poll(
        lambda: [d["serviceDeploymentArn"] for d in _deployments(ecs, cluster, service)
                 if d["serviceDeploymentArn"] != first["serviceDeploymentArn"]],
        bool,
        120,
        "green deployment",
    )[0]
    held = _poll(
        lambda: _describe(ecs, second_arn),
        lambda d: d["status"] in _TERMINAL
        or any(h["status"] == "AWAITING_ACTION" for h in d.get("lifecycleHookDetails", [])),
        900,
        "green deployment hook",
        lambda: _story(ecs, cluster, service),
    )
    hooks = [h for h in held.get("lifecycleHookDetails", []) if h["status"] == "AWAITING_ACTION"]
    assert hooks, f"the green deployment ended {held['status']!r} without holding at its hook"
    assert held["lifecycleStage"] == "POST_TEST_TRAFFIC_SHIFT", (
        f"the deployment held at {held['lifecycleStage']!r}, expected POST_TEST_TRAFFIC_SHIFT"
    )

    during = _probe(ctx, ecs, cluster, probe_td, network, host, blue_token, green_token)
    assert during == 12, (
        f"during the test phase production/test served {divmod(during, 10)!r}; "
        "expected (1, 2): production on blue, test on green"
    )

    ecs.continue_service_deployment(
        serviceDeploymentArn=second_arn, hookId=hooks[0]["hookId"], action="CONTINUE"
    )
    done = _poll(lambda: _describe(ecs, second_arn), lambda d: d["status"] in _TERMINAL, 900,
                 "green deployment", lambda: _story(ecs, cluster, service))
    assert done["status"] == "SUCCESSFUL", f"the green deployment ended {done['status']!r}"

    after = _probe(ctx, ecs, cluster, probe_td, network, host, blue_token, green_token)
    assert after // 10 == 2, (
        f"after the deployment production/test served {divmod(after, 10)!r}; "
        "expected production on green"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
