"""canary-deployment-holds-ten-percent-on-green-between-its-two-shifts."""
from __future__ import annotations

import json
import time
import uuid

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "canary-deployment-holds-ten-percent-on-green-between-its-two-shifts"
GROUP = "native-blue-green"
SERVICES = ["ecs", "elbv2"]

# AWS-published base image pinned by digest.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda"
)
_PORT = 8000
_TAG = {"Key": "sim2real", "Value": "ecs-native-canary"}
# Provisioning an ALB, two Fargate revisions and a twice-held deployment takes several minutes.
_RUN_BUDGET_S = 1500.0

# The Elastic Load Balancing actions ECS documents for its load balancer infrastructure role.
_ELB_ACTIONS = [
    "elasticloadbalancing:DescribeListeners",
    "elasticloadbalancing:DescribeRules",
    "elasticloadbalancing:DescribeTargetGroups",
    "elasticloadbalancing:DescribeTargetHealth",
    "elasticloadbalancing:RegisterTargets",
    "elasticloadbalancing:DeregisterTargets",
    "elasticloadbalancing:ModifyListener",
    "elasticloadbalancing:ModifyRule",
]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, what: str, probe, limit_s: float, pause_s: float = 2.0):
    """Poll ``probe`` until it returns something truthy, bounded by the check's time left."""
    left = ctx.time_left()
    budget = limit_s if left is None else max(1.0, min(limit_s, left - 60.0))
    end = time.monotonic() + budget
    last = None
    while True:
        last = probe()
        if last:
            return last
        if time.monotonic() > end:
            raise AssertionError(f"{what} did not happen within {int(budget)} s")
        time.sleep(pause_s)


def _retry_dependency(fn, attempts: int = 10) -> None:
    """Delete once the holder (an ENI being released) lets go; bounded with backoff."""
    pause = 2.0
    for attempt in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code not in ("DependencyViolation", "ResourceInUse") or attempt == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 1.6, 40.0)


def _network(ctx, ec2):
    """A VPC with two public subnets in distinct zones and the two security groups."""
    spec = lambda kind: [{"ResourceType": kind, "Tags": [_TAG]}]  # noqa: E731
    vpc = ec2.create_vpc(CidrBlock="10.84.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc)))
    igw = ec2.create_internet_gateway(TagSpecifications=spec("internet-gateway"))[
        "InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(lambda: _retry_dependency(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)))
    rtb = ec2.create_route_table(VpcId=vpc, TagSpecifications=spec("route-table"))[
        "RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=rtb),
                             "InvalidRouteTableID.NotFound"))
    ec2.create_route(RouteTableId=rtb, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"an ALB needs two zones; the region offers {zones!r}"
    subnets = []
    for index, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.84.{index}.0/24", AvailabilityZone=zone,
                                TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=s)))
        ec2.associate_route_table(RouteTableId=rtb, SubnetId=sid)
        subnets.append(sid)
    lb_sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-lb-"), Description="sim2real load balancer",
        VpcId=vpc, TagSpecifications=spec("security-group"))["GroupId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_security_group(GroupId=lb_sg)))
    ec2.authorize_security_group_ingress(GroupId=lb_sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
        "IpRanges": [{"CidrIp": cidr} for cidr in ctx.ingress_cidrs()]}])
    task_sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-task-"), Description="sim2real tasks",
        VpcId=vpc, TagSpecifications=spec("security-group"))["GroupId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_security_group(GroupId=task_sg)))
    ec2.authorize_security_group_ingress(GroupId=task_sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": _PORT, "ToPort": _PORT,
        "UserIdGroupPairs": [{"GroupId": lb_sg}]}])
    return vpc, subnets, lb_sg, task_sg


def _delete_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _elb_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-xsvc-ecslb-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="elb-traffic-shift", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _ELB_ACTIONS, "Resource": "*"}]}))
    return arn


def _target_group(ctx, elbv2, vpc: str, prefix: str) -> str:
    arn = elbv2.create_target_group(
        Name=ctx.unique_name(prefix)[:32], Protocol="HTTP", Port=_PORT, VpcId=vpc,
        TargetType="ip", HealthCheckPath="/", HealthCheckIntervalSeconds=5,
        HealthCheckTimeoutSeconds=4, HealthyThresholdCount=2, UnhealthyThresholdCount=2,
        Tags=[_TAG])["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(lambda: _delete_target_group(elbv2, arn))
    elbv2.modify_target_group_attributes(TargetGroupArn=arn, Attributes=[
        {"Key": "deregistration_delay.timeout_seconds", "Value": "5"}])
    return arn


def _delete_target_group(elbv2, arn: str) -> None:
    """Delete once no load balancer still lists the group; its release lags the LB delete."""
    end = time.monotonic() + 300
    pause = 2.0
    while True:
        try:
            group = elbv2.describe_target_groups(TargetGroupArns=[arn])["TargetGroups"][0]
            if not group.get("LoadBalancerArns"):
                elbv2.delete_target_group(TargetGroupArn=arn)
                return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "TargetGroupNotFound":
                return
            if code != "ResourceInUse" or time.monotonic() > end:
                raise
        if time.monotonic() > end:
            raise AssertionError(f"target group {arn} still attached after 300 s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _delete_load_balancer(elbv2, arn: str) -> None:
    elbv2.delete_load_balancer(LoadBalancerArn=arn)
    elbv2.get_waiter("load_balancers_deleted").wait(
        LoadBalancerArns=[arn], WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _forward(blue: str, green: str) -> list:
    return [{"Type": "forward", "ForwardConfig": {"TargetGroups": [
        {"TargetGroupArn": blue, "Weight": 1}, {"TargetGroupArn": green, "Weight": 0}]}}]


def _weights(elbv2, rule_arn: str) -> dict:
    rule = elbv2.describe_rules(RuleArns=[rule_arn])["Rules"][0]
    groups = rule["Actions"][0]["ForwardConfig"]["TargetGroups"]
    return {g["TargetGroupArn"]: g.get("Weight", 1) for g in groups}


def _registered(elbv2, tg_arn: str) -> set:
    found = elbv2.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]
    return {t["Target"]["Id"] for t in found if t["TargetHealth"]["State"] == "healthy"}


def _revision_ips(ecs, cluster: str, service: str, task_def: str) -> set:
    arns = ecs.list_tasks(cluster=cluster, serviceName=service, desiredStatus="RUNNING")["taskArns"]
    tasks = ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"] if arns else []
    ips = set()
    for task in tasks:
        if task["taskDefinitionArn"] != task_def or task["lastStatus"] != "RUNNING":
            continue
        for attachment in task.get("attachments", []):
            for detail in attachment.get("details", []):
                if detail["name"] == "privateIPv4Address":
                    ips.add(detail["value"])
    return ips


def _task_definition(ctx, ecs, family: str, label: str) -> str:
    script = (f"mkdir -p /srv/www && printf %s \"$RELEASE_LABEL\" > /srv/www/index.html"
              f" && cd /srv/www && exec python3 -m http.server {_PORT}")
    arn = ecs.register_task_definition(
        family=family, networkMode="awsvpc", requiresCompatibilities=["FARGATE"],
        cpu="256", memory="512", tags=[{"key": "sim2real", "value": _TAG["Value"]}],
        containerDefinitions=[{
            "name": "web", "image": _IMAGE, "essential": True,
            "entryPoint": ["sh", "-c"], "command": [script],
            "environment": [{"name": "RELEASE_LABEL", "value": label}],
            "portMappings": [{"containerPort": _PORT, "protocol": "tcp"}],
        }])["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _drop_task_definition(ecs, arn))
    return arn


def _drop_task_definition(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


def _delete_service(ecs, cluster: str, service: str) -> None:
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ServiceNotFoundException",
                                                 "ServiceNotActiveException"):
            raise
    end = time.monotonic() + 600
    while True:
        found = ecs.describe_services(cluster=cluster, services=[service])["services"]
        running = ecs.list_tasks(cluster=cluster, desiredStatus="RUNNING")["taskArns"]
        stopped_all = not running and not _pending_stops(ecs, cluster)
        if (not found or found[0]["status"] == "INACTIVE") and stopped_all:
            return
        if time.monotonic() > end:
            raise AssertionError(f"service {service} still draining after 600 s")
        time.sleep(2)


def _pending_stops(ecs, cluster: str) -> list:
    """Tasks told to stop that have not reached STOPPED yet."""
    arns = ecs.list_tasks(cluster=cluster, desiredStatus="STOPPED")["taskArns"]
    if not arns:
        return []
    tasks = ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"]
    return [t["taskArn"] for t in tasks if t["lastStatus"] != "STOPPED"]


def _create_service(ctx, ecs, **kwargs) -> dict:
    """CreateService, retried while the fresh role is not yet assumable by ECS."""
    for attempt in range(10):
        try:
            return ecs.create_service(**kwargs)["service"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterException" or "role" not in err["Message"].lower() \
                    or attempt == 9:
                raise
        time.sleep(min(2.0 * 2 ** attempt, 20.0))
    raise AssertionError("unreachable")


def _deployments(ecs, cluster: str, service: str) -> list:
    arns = ecs.list_service_deployments(cluster=cluster, service=service)["serviceDeployments"]
    names = [d["serviceDeploymentArn"] for d in arns]
    if not names:
        return []
    return ecs.describe_service_deployments(serviceDeploymentArns=names)["serviceDeployments"]


def _get(ctx, base: str, headers: dict | None = None) -> tuple[int, str]:
    try:
        resp = requests.get(base + "/", headers=headers or {}, timeout=10, verify=ctx.http_verify)
    except requests.RequestException as exc:
        return -1, type(exc).__name__
    return resp.status_code, resp.text


def _bodies(ctx, base: str, headers: dict | None, count: int) -> list:
    return [_get(ctx, base, headers) for _ in range(count)]


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:e2e",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A CANARY deployment at 10% shifts production in two steps: between them the rule sends 10%
    to the group holding the new revision and 90% to the one holding the old, then all to new."""
    ecs = ctx.client("ecs")
    elbv2 = ctx.client("elbv2")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    nonce = uuid.uuid4().hex[:10]
    blue_label, green_label = f"stable-{nonce}", f"canary-{nonce}"

    vpc, subnets, lb_sg, task_sg = _network(ctx, ec2)
    role_arn = _elb_role(ctx, iam)
    first_tg = _target_group(ctx, elbv2, vpc, "sim2real-xsvc-c1-")
    second_tg = _target_group(ctx, elbv2, vpc, "sim2real-xsvc-c2-")

    lb = elbv2.create_load_balancer(
        Name=ctx.unique_name("sim2real-xsvc-alb-")[:32], Subnets=subnets, SecurityGroups=[lb_sg],
        Scheme="internet-facing", Type="application", Tags=[_TAG])["LoadBalancers"][0]
    lb_arn = lb["LoadBalancerArn"]
    ctx.on_cleanup(_teardown(lambda: _delete_load_balancer(elbv2, lb_arn), "LoadBalancerNotFound"))
    listener = elbv2.create_listener(
        LoadBalancerArn=lb_arn, Protocol="HTTP", Port=80, Tags=[_TAG],
        DefaultActions=[{"Type": "fixed-response", "FixedResponseConfig": {
            "StatusCode": "404", "ContentType": "text/plain", "MessageBody": "no rule"}}],
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(_teardown(lambda: elbv2.delete_listener(ListenerArn=listener),
                             "ListenerNotFound"))
    prod_rule = elbv2.create_rule(
        ListenerArn=listener, Priority=5, Actions=_forward(first_tg, second_tg), Tags=[_TAG],
        Conditions=[{"Field": "path-pattern", "PathPatternConfig": {"Values": ["/*"]}}],
    )["Rules"][0]["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: elbv2.delete_rule(RuleArn=prod_rule), "RuleNotFound"))

    cluster = ctx.unique_name("sim2real-xsvc-cl-")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": _TAG["Value"]}])
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))
    family = ctx.unique_name("sim2real-xsvc-td-")
    blue_td = _task_definition(ctx, ecs, family, blue_label)
    green_td = _task_definition(ctx, ecs, family, green_label)

    canary = {"canaryPercent": 10.0, "canaryBakeTimeInMinutes": 0}
    service = ctx.unique_name("sim2real-xsvc-svc-")
    _create_service(
        ctx, ecs, cluster=cluster, serviceName=service, taskDefinition=blue_td, desiredCount=1,
        launchType="FARGATE",
        loadBalancers=[{
            "targetGroupArn": first_tg, "containerName": "web", "containerPort": _PORT,
            "advancedConfiguration": {"alternateTargetGroupArn": second_tg,
                                      "productionListenerRule": prod_rule, "roleArn": role_arn}}],
        deploymentController={"type": "ECS"},
        deploymentConfiguration={"strategy": "CANARY", "canaryConfiguration": canary,
                                 "bakeTimeInMinutes": 0,
                                 "maximumPercent": 200, "minimumHealthyPercent": 100},
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": subnets, "securityGroups": [task_sg], "assignPublicIp": "ENABLED"}},
        tags=[{"key": "sim2real", "value": _TAG["Value"]}])
    ctx.on_cleanup(lambda: _delete_service(ecs, cluster, service))

    base = ctx.endpoint_url(lb["DNSName"], scheme="http")
    _wait_for(ctx, "the stable revision answering through the production rule",
              lambda: _get(ctx, base) == (200, blue_label), 900)
    first = _wait_for(ctx, "the first service deployment finishing", lambda: [
        d for d in _deployments(ecs, cluster, service) if d["status"] == "SUCCESSFUL"], 600)
    known = {d["serviceDeploymentArn"] for d in first}

    ecs.update_service(
        cluster=cluster, service=service, taskDefinition=green_td,
        deploymentConfiguration={
            "strategy": "CANARY", "canaryConfiguration": canary, "bakeTimeInMinutes": 0,
            "maximumPercent": 200, "minimumHealthyPercent": 100,
            "lifecycleHooks": [{"targetType": "PAUSE",
                                "lifecycleStages": ["PRE_PRODUCTION_TRAFFIC_SHIFT"],
                                "timeoutConfiguration": {"timeoutInMinutes": 30,
                                                         "action": "ROLLBACK"}}]})

    def awaiting():
        for dep in _deployments(ecs, cluster, service):
            if dep["serviceDeploymentArn"] in known:
                continue
            waiting = [h for h in dep.get("lifecycleHookDetails", [])
                       if h["status"] == "AWAITING_ACTION"]
            if waiting:
                return dep, waiting[0]
        return None

    deployment, hook = _wait_for(ctx, "the canary deployment pausing before its first shift",
                                 awaiting, 900)
    dep_arn = deployment["serviceDeploymentArn"]
    green_ips = _revision_ips(ecs, cluster, service, green_td)
    blue_ips = _revision_ips(ecs, cluster, service, blue_td)
    assert len(green_ips) == 1 and len(blue_ips) == 1, (
        f"before the first shift {len(blue_ips)} stable and {len(green_ips)} canary task(s) run")
    # Which group is primary alternates between deployments; grade it by the tasks it holds.
    holders = {tg: _registered(elbv2, tg) for tg in (first_tg, second_tg)}
    new_group = [tg for tg, ips in holders.items() if ips == green_ips]
    old_group = [tg for tg, ips in holders.items() if ips == blue_ips]
    assert len(new_group) == 1 and len(old_group) == 1, (
        f"the two target groups hold {[len(i) for i in holders.values()]!r} healthy target(s); "
        "expected the canary task in one group and the stable task in the other")
    new_tg, old_tg = new_group[0], old_group[0]
    before = _weights(elbv2, prod_rule)
    assert before[new_tg] == 0 and before[old_tg] > 0, (
        f"before the first shift the rule weighs new={before[new_tg]!r} old={before[old_tg]!r}; "
        "expected every production request on the stable revision")

    ecs.continue_service_deployment(serviceDeploymentArn=dep_arn, hookId=hook["hookId"],
                                    action="CONTINUE")

    def second_hold():
        found = awaiting()
        if found and _weights(elbv2, prod_rule)[new_tg] > 0:
            return found
        return None

    deployment, hook = _wait_for(ctx, "the canary deployment pausing before its second shift",
                                 second_hold, 900)
    during = _weights(elbv2, prod_rule)
    share = during[new_tg] / (during[new_tg] + during[old_tg])
    assert abs(share - 0.10) < 1e-9, (
        f"between the shifts the rule weighs new={during[new_tg]!r} old={during[old_tg]!r}, "
        f"a {share:.4f} share; expected 0.10 on the canary revision")
    assert _registered(elbv2, new_tg) == green_ips and _registered(elbv2, old_tg) == blue_ips, (
        "between the shifts the canary group must still hold only the canary task and the "
        f"original group only the stable task; they hold {len(_registered(elbv2, new_tg))} and "
        f"{len(_registered(elbv2, old_tg))} healthy target(s)")

    ecs.continue_service_deployment(serviceDeploymentArn=dep_arn, hookId=hook["hookId"],
                                    action="CONTINUE")

    def finished():
        dep = ecs.describe_service_deployments(
            serviceDeploymentArns=[dep_arn])["serviceDeployments"][0]
        return dep if dep["status"] in ("SUCCESSFUL", "STOPPED", "ROLLBACK_SUCCESSFUL",
                                         "ROLLBACK_FAILED") else None

    final = _wait_for(ctx, "the canary deployment reaching a terminal status", finished, 900)
    assert final["status"] == "SUCCESSFUL", (
        f"the continued canary deployment ended {final['status']!r}, expected SUCCESSFUL")
    after = _weights(elbv2, prod_rule)
    assert after[new_tg] > 0 and after[old_tg] == 0, (
        f"after the second shift the rule weighs new={after[new_tg]!r} old={after[old_tg]!r}; "
        "expected all production traffic on the canary revision")
    served = _bodies(ctx, base, None, 4)
    assert served == [(200, green_label)] * 4, (
        f"production after the deployment answered {served!r}, expected the canary revision")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
