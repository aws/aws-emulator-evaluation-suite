"""ecsnt-zero-desired-services-hold-no-task-and-register-no-target."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecsnt-zero-desired-services-hold-no-task-and-register-no-target"
GROUP = "environment-fidelity"
SERVICES = ['ec2', 'ecs', 'elbv2']

#: Teardown waits on dependents releasing: the ALB's ENIs before its subnets and groups, DRAINING
#: services before the cluster.
_TEARDOWN_DEADLINE_S = 480


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """Both services' desired, running and pending counts are 0, the cluster holds no task in
    either desired status, and neither target group lists a target — proven live, not a dead
    view, by a hand-registered target appearing immediately.
    """
    ecs = ctx.client("ecs")
    elb = ctx.client("elbv2")
    tok = ctx.unique_name("sim2real-ecsnt-")
    est = _estate(ctx, tok)
    names = [s["serviceName"] for s in est["services"].values()]

    svcs = ecs.describe_services(cluster=est["cluster"], services=names)["services"]
    counts = sorted((s["serviceName"], s["desiredCount"], s["runningCount"], s["pendingCount"])
                    for s in svcs)
    assert counts == sorted((n, 0, 0, 0) for n in names), f"service counts: {counts!r}"
    for status in ("RUNNING", "STOPPED"):
        tasks = ecs.list_tasks(cluster=est["cluster"], desiredStatus=status)["taskArns"]
        assert tasks == [], f"the cluster lists {status} tasks: {tasks!r}"
    cl = _poll(lambda: ecs.describe_clusters(clusters=[est["cluster"]])["clusters"][0],
               lambda c: c["activeServicesCount"] == 2, timeout_s=60,
               description="the cluster counts both services")
    assert (cl["runningTasksCount"], cl["pendingTasksCount"]) == (0, 0), f"cluster counters: {cl!r}"
    for name, tg in est["tgs"].items():
        health = elb.describe_target_health(TargetGroupArn=tg)["TargetHealthDescriptions"]
        assert health == [], f"the {name} target group lists {health!r}"

    # Barrier: the health view does list a registration, so the emptiness above is a fact.
    elb.register_targets(TargetGroupArn=est["tgs"]["rolling"], Targets=[{"Id": "10.0.0.77",
                                                                        "Port": 80}])
    listed = _poll(lambda: elb.describe_target_health(TargetGroupArn=est["tgs"]["rolling"])[
        "TargetHealthDescriptions"], bool, timeout_s=60, description="the manual target listed")
    assert [d["Target"]["Id"] for d in listed] == ["10.0.0.77"], f"listed: {listed!r}"
    elb.deregister_targets(TargetGroupArn=est["tgs"]["rolling"], Targets=[{"Id": "10.0.0.77",
                                                                          "Port": 80}])


#: The stack's one container image, verbatim: a public-registry nginx, not a private ECR repo.
_IMAGE = "public.ecr.aws/docker/library/nginx:1.30"
_VPC_CIDR = "10.0.0.0/16"
_EXEC_POLICY = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
_ECS_TASKS_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
#: A fresh role is not immediately usable by ECS (measured ~10 s before RunTask stops answering
#: "unable to assume the role"); CreateService validating the task role is bounded the same way.
_ROLE_DEADLINE_S = 120


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=5.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result. Raises on the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s. Last: {last!r}")
        time.sleep(interval_s)


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; raises itself when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _retry_teardown(fn, what: str, *, codes=("DependencyViolation",), timeout_s=None) -> None:
    """Delete, retrying only while a DEPENDENT is still releasing (an ALB ENI, a draining service).

    A NotFound is success: the resource is already gone. Any other failure raises.
    """
    deadline = time.monotonic() + (timeout_s or _TEARDOWN_DEADLINE_S)
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code:
                return
            if code not in codes or time.monotonic() >= deadline:
                raise RuntimeError(f"teardown of {what} failed: {code}") from exc
        time.sleep(5)  # a dependent (ENI, draining service) is still releasing


def _tagspec(kind: str, name: str) -> list[dict]:
    """Tag at create, in the same call."""
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "ecsnt"}]}]


def _azs(ctx, n: int = 2) -> list[str]:
    """n available, plain availability zones (an ALB needs two)."""
    zones = sorted(z["ZoneName"] for z in ctx.client("ec2").describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= n, f"the region offers {zones!r}, the carve needs {n} zones"
    return zones[:n]


def _isolated_network(ctx, tok: str, *, cidr: str = _VPC_CIDR, n: int = 2) -> dict:
    """The stack's VPC: one /24 PRIVATE_ISOLATED subnet per zone, no IGW, no NAT, no endpoint."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", tok))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    base = cidr.split(".")
    subnets = []
    for i, az in enumerate(_azs(ctx, n)):
        sub = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"{base[0]}.{base[1]}.{i}.0/24", AvailabilityZone=az,
            TagSpecifications=_tagspec("subnet", tok))["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sub: _retry_teardown(lambda: ec2.delete_subnet(SubnetId=s),
                                                     f"subnet {s}"))
        subnets.append(sub)
    return {"vpc": vpc, "subnets": subnets}


def _http_sg(ctx, tok: str, vpc: str, suffix: str, description: str) -> str:
    """One of the stack's two groups: TCP 80 from anywhere, all outbound."""
    ec2 = ctx.client("ec2")
    sg = ec2.create_security_group(GroupName=f"{tok}-{suffix}", Description=description,
                                   VpcId=vpc,
                                   TagSpecifications=_tagspec("security-group", tok))["GroupId"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: ec2.delete_security_group(GroupId=sg),
                                           f"security group {sg}"))
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
        "IpRanges": [{"CidrIp": cidr, "Description": "Allow HTTP traffic"}
                     for cidr in ctx.ingress_cidrs()]}])
    return sg


def _role(ctx, name: str, *, managed: str | None = None) -> str:
    """An ecs-tasks role (the stack's execution role carries the managed execution policy)."""
    iam = ctx.client("iam")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_ECS_TASKS_TRUST,
                          Tags=[{"Key": "sim2real", "Value": "ecsnt"}])["Role"]["Arn"]

    def _delete() -> None:
        if managed:
            _retry_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=managed),
                            f"role {name} policy", codes=())
        _retry_teardown(lambda: iam.delete_role(RoleName=name), f"role {name}",
                        codes=("DeleteConflict",))

    ctx.on_cleanup(_delete)
    if managed:
        iam.attach_role_policy(RoleName=name, PolicyArn=managed)
    return arn


def _cluster(ctx, name: str, **kw) -> dict:
    """The stack's cluster: Fargate capacity providers enabled. Its delete waits on DRAINING
    services (measured: well over a minute after a desired-0 service is deleted)."""
    ecs = ctx.client("ecs")
    kw.setdefault("capacityProviders", ["FARGATE", "FARGATE_SPOT"])
    out = ecs.create_cluster(clusterName=name, **kw)["cluster"]
    ctx.on_cleanup(lambda: _retry_teardown(
        lambda: ecs.delete_cluster(cluster=name), f"cluster {name}",
        codes=("ClusterContainsServicesException", "ClusterContainsTasksException")))
    return out


def _container(**overrides) -> dict:
    """The stack's container `app`: the public nginx image serving TCP 80."""
    c = {"name": "app", "image": _IMAGE, "essential": True,
         "portMappings": [{"containerPort": 80, "protocol": "tcp"}]}
    c.update(overrides)
    return c


def _task_definition(ctx, family: str, **kw) -> dict:
    """A Fargate awsvpc 256/512 task definition; deregistered and deleted on cleanup."""
    ecs = ctx.client("ecs")
    args = {"family": family, "requiresCompatibilities": ["FARGATE"], "networkMode": "awsvpc",
            "cpu": "256", "memory": "512", "containerDefinitions": [_container()]}
    args.update(kw)
    td = ecs.register_task_definition(**{k: v for k, v in args.items() if v is not None})[
        "taskDefinition"]
    arn = td["taskDefinitionArn"]

    def _delete() -> None:
        _retry_teardown(lambda: ecs.deregister_task_definition(taskDefinition=arn),
                        f"task definition {arn}", codes=())
        _retry_teardown(lambda: ecs.delete_task_definitions(taskDefinitions=[arn]),
                        f"task definition {arn} delete", codes=())

    ctx.on_cleanup(_delete)
    return td


def _internal_alb(ctx, name: str, subnets: list[str], sg: str) -> dict:
    """The stack's ALB: internal, in the isolated subnets."""
    elb = ctx.client("elbv2")
    lb = elb.create_load_balancer(Name=name, Subnets=subnets, SecurityGroups=[sg],
                                  Scheme="internal", Type="application",
                                  Tags=[{"Key": "sim2real", "Value": "ecsnt"}])["LoadBalancers"][0]
    arn = lb["LoadBalancerArn"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: elb.delete_load_balancer(LoadBalancerArn=arn),
                                           f"load balancer {arn}", codes=()))
    return lb


def _ip_target_group(ctx, name: str, vpc: str) -> str:
    """The stack's target group: HTTP 80, IP targets, health check on `/`."""
    elb = ctx.client("elbv2")
    arn = elb.create_target_group(Name=name, Protocol="HTTP", Port=80, VpcId=vpc,
                                  TargetType="ip", HealthCheckEnabled=True, HealthCheckPath="/",
                                  HealthCheckProtocol="HTTP",
                                  Tags=[{"Key": "sim2real", "Value": "ecsnt"}],
                                  )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: elb.delete_target_group(TargetGroupArn=arn),
                                           f"target group {arn}", codes=("ResourceInUse",)))
    return arn


def _listener(ctx, lb: str, port: int, tg: str) -> str:
    """An HTTP listener forwarding to tg; deleted before its target group (LIFO)."""
    elb = ctx.client("elbv2")
    arn = elb.create_listener(LoadBalancerArn=lb, Port=port, Protocol="HTTP",
                              DefaultActions=[{"Type": "forward", "TargetGroupArn": tg}],
                              )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: elb.delete_listener(ListenerArn=arn),
                                           f"listener {arn}", codes=()))
    return arn


def _service(ctx, cluster: str, name: str, td: str, net: dict, sg: str, tg: str | None, *,
             controller: str = "ECS", platform: str = "LATEST", **kw) -> dict:
    """One of the stack's two services, at desiredCount 0, deleted with force on cleanup."""
    ecs = ctx.client("ecs")
    args = {"cluster": cluster, "serviceName": name, "taskDefinition": td, "desiredCount": 0,
            "launchType": "FARGATE", "platformVersion": platform,
            "networkConfiguration": {"awsvpcConfiguration": {
                "subnets": net["subnets"], "securityGroups": [sg], "assignPublicIp": "DISABLED"}},
            "deploymentController": {"type": controller}, "enableExecuteCommand": True,
            "healthCheckGracePeriodSeconds": 0,
            "deploymentConfiguration": {"maximumPercent": 200, "minimumHealthyPercent": 100}}
    if controller == "ECS":
        args["deploymentConfiguration"]["deploymentCircuitBreaker"] = {"enable": False,
                                                                      "rollback": False}
    if tg:
        args["loadBalancers"] = [{"targetGroupArn": tg, "containerName": "app",
                                  "containerPort": 80}]
    args.update(kw)
    deadline = time.monotonic() + _ROLE_DEADLINE_S
    while True:
        try:
            svc = ecs.create_service(**args)["service"]
            break
        except ClientError as exc:
            # The one propagation refusal: a fresh task role not yet visible to ECS.
            if "taskRoleArn" not in str(exc) or time.monotonic() >= deadline:
                raise
        time.sleep(5)
    ctx.on_cleanup(lambda: _retry_teardown(
        lambda: ecs.delete_service(cluster=cluster, service=name, force=True),
        f"service {name}", codes=()))
    return svc


def _estate(ctx, tok: str, *, alb: bool = True) -> dict:
    """The whole carved stack: isolated VPC, the two groups, cluster, roles, the rolling and the
    blue-green task definitions and services at desiredCount 0, an internal ALB with one target
    group and listener per service (80 and 8080). Every name is a ctx.unique_name derivative."""
    net = _isolated_network(ctx, tok)
    svc_sg = _http_sg(ctx, tok, net["vpc"], "svc", "Security group for ECS services")
    alb_sg = _http_sg(ctx, tok, net["vpc"], "alb", "Security group for Application Load Balancer")
    execution = _role(ctx, f"{tok}-exec", managed=_EXEC_POLICY)
    task_role = _role(ctx, f"{tok}-task")
    _cluster(ctx, tok)
    tds = {k: _task_definition(ctx, f"{tok}-{k}", executionRoleArn=execution,
                               taskRoleArn=task_role)["taskDefinitionArn"]
           for k in ("rolling", "bluegreen")}
    est = {"tok": tok, "cluster": tok, "net": net, "svc_sg": svc_sg, "alb_sg": alb_sg,
           "exec_role": execution, "task_role": task_role, "tds": tds}
    if not alb:
        return est
    lb = _internal_alb(ctx, tok, net["subnets"], alb_sg)
    tgs = {"rolling": _ip_target_group(ctx, f"{tok}-r", net["vpc"]),
           "bluegreen": _ip_target_group(ctx, f"{tok}-b", net["vpc"])}
    _listener(ctx, lb["LoadBalancerArn"], 80, tgs["rolling"])
    _listener(ctx, lb["LoadBalancerArn"], 8080, tgs["bluegreen"])
    services = {
        "rolling": _service(ctx, tok, f"{tok}-rolling", tds["rolling"], net, svc_sg,
                            tgs["rolling"], controller="ECS", platform="LATEST"),
        "bluegreen": _service(ctx, tok, f"{tok}-bluegreen", tds["bluegreen"], net, svc_sg,
                              tgs["bluegreen"], controller="CODE_DEPLOY", platform="1.4.0"),
    }
    est.update({"lb": lb, "tgs": tgs, "services": services})
    return est


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
