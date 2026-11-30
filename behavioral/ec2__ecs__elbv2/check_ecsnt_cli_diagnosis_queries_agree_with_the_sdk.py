"""ecsnt-cli-diagnosis-queries-agree-with-the-sdk."""

from __future__ import annotations

import json
import time
import subprocess

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "ecsnt-cli-diagnosis-queries-agree-with-the-sdk"
GROUP = "diagnosis-walk"
SERVICES = ['ec2', 'ecs', 'elbv2']

#: Teardown waits on dependents releasing: the ALB's ENIs before its subnets and groups, DRAINING
#: services before the cluster.
_TEARDOWN_DEADLINE_S = 480


@tags("axis:happy-path", "concern:e2e", "plane:control", "cap:c1")
def run(ctx) -> None:
    """The CLI's own --query/JMESPath projections (length(), a filter, a pipe to [0], --filter vs
    --filters) over the carved estate land on exactly what the SDK reads: service ARNs, desired and
    running sums, the image, the subnets' VPC, egress gateway/route counts and the ALB's scheme.
    """
    require_tools("aws")
    tok = ctx.unique_name("sim2real-ecsnt-")
    est = _estate(ctx, tok)
    cluster, vpc = est["cluster"], est["net"]["vpc"]

    arns = _aws(ctx, "ecs", "list-services", "--cluster", cluster, "--query", "serviceArns").split()
    assert sorted(arns) == sorted(s["serviceArn"] for s in est["services"].values()), (
        f"list-services --query serviceArns gave {arns!r}")
    rows = [line.split("\t") for line in _aws(
        ctx, "ecs", "describe-services", "--cluster", cluster, "--services", *arns, "--query",
        "services[].[serviceName,desiredCount,runningCount,taskDefinition]").splitlines()]
    assert len(rows) == 2 and all(len(r) == 4 for r in rows), f"service rows: {rows!r}"
    assert sorted((r[0], r[1], r[2]) for r in rows) == sorted(
        (f"{tok}-{k}", "0", "0") for k in ("bluegreen", "rolling")), f"service rows: {rows!r}"
    assert sorted(r[3] for r in rows) == sorted(est["tds"].values()), f"task definitions: {rows!r}"
    images = sorted({_aws(ctx, "ecs", "describe-task-definition", "--task-definition", r[3],
                          "--query", "taskDefinition.containerDefinitions[].image")
                     for r in rows})
    assert images == [_IMAGE], f"describe-task-definition images: {images!r}"
    subnets = _aws(ctx, "ecs", "describe-services", "--cluster", cluster, "--services", *arns,
                   "--query", "services[].networkConfiguration.awsvpcConfiguration.subnets[]").split()
    assert sorted(set(subnets)) == sorted(est["net"]["subnets"]), f"subnets: {subnets!r}"
    got_vpc = _aws(ctx, "ec2", "describe-subnets", "--subnet-ids", subnets[0], "--query",
                   "Subnets[0].VpcId")
    assert got_vpc == vpc, f"describe-subnets resolved {got_vpc!r}, the estate VPC is {vpc!r}"
    counts = (
        _aws(ctx, "ec2", "describe-internet-gateways", "--filters",
             f"Name=attachment.vpc-id,Values={vpc}", "--query", "length(InternetGateways)"),
        _aws(ctx, "ec2", "describe-nat-gateways", "--filter", f"Name=vpc-id,Values={vpc}",
             "Name=state,Values=available,pending", "--query", "length(NatGateways)"),
        _aws(ctx, "ec2", "describe-vpc-endpoints", "--filters", f"Name=vpc-id,Values={vpc}",
             "--query", "length(VpcEndpoints)"),
        _aws(ctx, "ec2", "describe-route-tables", "--filters", f"Name=vpc-id,Values={vpc}",
             "--query", "length(RouteTables[].Routes[?DestinationCidrBlock=='0.0.0.0/0'][])"),
    )
    assert counts == ("0", "0", "0", "0"), f"igw/nat/endpoint/default-route counts: {counts!r}"
    scheme = _aws(ctx, "elbv2", "describe-load-balancers", "--query",
                  f"LoadBalancers[?VpcId=='{vpc}'].Scheme | [0]")
    assert scheme == "internal", f"the VPC's load balancer scheme read {scheme!r}"


def _aws(ctx, *argv: str) -> str:
    """One aws CLI call with --output text; stripped stdout, raising with stderr on failure."""
    proc = subprocess.run(["aws", *argv, "--region", ctx.region, "--output", "text"],
                          capture_output=True, text=True, env=ctx.subprocess_env(), timeout=120)
    assert proc.returncode == 0, f"aws {' '.join(argv)} exited {proc.returncode}: {proc.stderr!r}"
    return proc.stdout.strip()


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
    """One of the stack's two groups: no inbound rule, all outbound."""
    ec2 = ctx.client("ec2")
    sg = ec2.create_security_group(GroupName=f"{tok}-{suffix}", Description=description,
                                   VpcId=vpc,
                                   TagSpecifications=_tagspec("security-group", tok))["GroupId"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: ec2.delete_security_group(GroupId=sg),
                                           f"security group {sg}"))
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
