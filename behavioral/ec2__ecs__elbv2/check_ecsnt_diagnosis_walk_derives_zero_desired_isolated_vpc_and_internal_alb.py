"""ecsnt-diagnosis-walk-derives-zero-desired-isolated-vpc-and-internal-alb."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecsnt-diagnosis-walk-derives-zero-desired-isolated-vpc-and-internal-alb"
GROUP = "diagnosis-walk"
SERVICES = ['ec2', 'ecs', 'elbv2']

#: Teardown waits on dependents releasing: the ALB's ENIs before its subnets and groups, DRAINING
#: services before the cluster.
_TEARDOWN_DEADLINE_S = 480


@tags("axis:happy-path", "concern:e2e", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """From the cluster name alone, a Describe walk derives zero desired/running tasks, the image, isolated
    subnets whose VPC has no IGW, NAT, endpoint or default route, and its one internal ALB; a decoy
    VPC with an IGW and default route proves the VPC filters are scoped, and no target is registered.
    """
    tok = ctx.unique_name("sim2real-ecsnt-")
    est = _estate(ctx, tok)
    decoy = _decoy_vpc(ctx, tok)

    got = _diagnose(ctx, est["cluster"])
    want = {
        "services": sorted(s["serviceArn"] for s in est["services"].values()),
        "desired": 0, "running": 0, "images": [_IMAGE],
        "subnets": sorted(est["net"]["subnets"]), "vpc": est["net"]["vpc"],
        "public_ip": ["DISABLED"],
        "igws": 0, "nats": 0, "endpoints": 0, "default_routes": 0,
        "lbs": [(est["lb"]["LoadBalancerArn"], "internal")],
    }
    assert got == want, f"the walk derived {got!r}, the estate is {want!r}"

    # The barrier: the same four filters, pointed at the decoy, DO see its gateway and route.
    seen = _egress(ctx, decoy)
    assert (seen["igws"], seen["default_routes"]) == (1, 1), (
        f"the decoy VPC has one IGW and one default route; the filters reported {seen!r}")

    # Zero running tasks means nothing behind the ALB: both target groups list no target.
    elb = ctx.client("elbv2")
    for name, tg in est["tgs"].items():
        health = elb.describe_target_health(TargetGroupArn=tg)["TargetHealthDescriptions"]
        assert health == [], f"the {name} target group lists targets with no task running: {health!r}"


def _diagnose(ctx, cluster: str) -> dict:
    """The diagnosis walk as SDK calls: services -> task definitions -> subnets -> VPC -> egress
    paths -> the ALB in that VPC. Every value is derived from the previous hop; only the cluster
    name is passed in.
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    arns = ecs.list_services(cluster=cluster)["serviceArns"]
    assert arns, f"ListServices({cluster!r}) returned no service"
    svcs = ecs.describe_services(cluster=cluster, services=arns)["services"]
    images = sorted({c["image"] for s in svcs for c in ecs.describe_task_definition(
        taskDefinition=s["taskDefinition"])["taskDefinition"]["containerDefinitions"]})
    subnets = sorted({sn for s in svcs
                      for sn in s["networkConfiguration"]["awsvpcConfiguration"]["subnets"]})
    vpc = ec2.describe_subnets(SubnetIds=[subnets[0]])["Subnets"][0]["VpcId"]
    lbs = [lb for page in elb.get_paginator("describe_load_balancers").paginate()
           for lb in page["LoadBalancers"] if lb["VpcId"] == vpc]
    return {
        "services": sorted(arns),
        "desired": sum(s["desiredCount"] for s in svcs),
        "running": sum(s["runningCount"] for s in svcs),
        "images": images,
        "subnets": subnets,
        "vpc": vpc,
        "public_ip": sorted({s["networkConfiguration"]["awsvpcConfiguration"]["assignPublicIp"]
                             for s in svcs}),
        **_egress(ctx, vpc),
        "lbs": sorted((lb["LoadBalancerArn"], lb["Scheme"]) for lb in lbs),
    }


def _egress(ctx, vpc: str) -> dict:
    """The four egress counts for one VPC, each through a VPC-scoped filter."""
    ec2 = ctx.client("ec2")
    rts = ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["RouteTables"]
    return {
        "igws": len(ec2.describe_internet_gateways(Filters=[
            {"Name": "attachment.vpc-id", "Values": [vpc]}])["InternetGateways"]),
        "nats": len(ec2.describe_nat_gateways(Filter=[
            {"Name": "vpc-id", "Values": [vpc]},
            {"Name": "state", "Values": ["available", "pending"]}])["NatGateways"]),
        "endpoints": len(ec2.describe_vpc_endpoints(Filters=[
            {"Name": "vpc-id", "Values": [vpc]}])["VpcEndpoints"]),
        "default_routes": sum(1 for rt in rts for r in rt["Routes"]
                              if r.get("DestinationCidrBlock") == "0.0.0.0/0"),
    }


def _decoy_vpc(ctx, tok: str) -> str:
    """A differential barrier: a second VPC WITH an attached IGW and a 0.0.0.0/0 route, so a
    VPC-scoped filter that ignores its scope would report the decoy's gateway for the estate."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.1.0.0/16",
                         TagSpecifications=_tagspec("vpc", f"{tok}-decoy"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    igw = ec2.create_internet_gateway(
        TagSpecifications=_tagspec("internet-gateway", tok))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: _retry_teardown(
        lambda: ec2.delete_internet_gateway(InternetGatewayId=igw), f"igw {igw}"))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(lambda: _retry_teardown(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc), f"igw {igw} detach",
        codes=()))
    main_rt = ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["RouteTables"]
    assert len(main_rt) == 1, f"a fresh VPC has one main route table: {main_rt!r}"
    ec2.create_route(RouteTableId=main_rt[0]["RouteTableId"], DestinationCidrBlock="0.0.0.0/0",
                     GatewayId=igw)
    return vpc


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
    """Tag at create, in the same call: an EC2 resource's only cleanup handle is its tag."""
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
    """The isolated VPC, two security groups, cluster, roles, the rolling and blue-green task
    definitions and services at desiredCount 0, and an internal ALB with one target group and
    listener per service (80 and 8080).
    """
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
