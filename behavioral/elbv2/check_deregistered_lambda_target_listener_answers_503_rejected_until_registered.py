"""deregistered-lambda-target-listener-answers-503-rejected-until-registered."""
from __future__ import annotations

import http.client
import io
import json
import time
import urllib.parse
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deregistered-lambda-target-listener-answers-503-rejected-until-registered"
GROUP = "data-plane"
SERVICES = ["elbv2"]

_TAG = {"Key": "sim2real", "Value": "deregistered-lambda-target-listener-answers-503"}
_VPC_CIDR = "10.214.0.0/16"
_SERVED = "served by the registered function"
_UNAVAILABLE = (
    "<html>\r\n<head><title>503 Service Temporarily Unavailable</title></head>\r\n<body>\r\n"
    "<center><h1>503 Service Temporarily Unavailable</h1></center>\r\n</body>\r\n</html>\r\n"
)

_HANDLER = '''
def handler(event, context):
    return {
        "statusCode": 200,
        "statusDescription": "200 OK",
        "isBase64Encoded": False,
        "headers": {"Content-Type": "text/plain", "X-Answered-By": "function"},
        "body": "served by the registered function",
    }
'''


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


def _patient(undo, busy: str, *not_found: str, attempts: int = 10):
    """A cleanup that waits out ``busy`` (a dependency still releasing) with backoff, then raises."""

    def run_undo() -> None:
        pause = 2.0
        for attempt in range(attempts):
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in not_found:
                    return
                if code != busy or attempt == attempts - 1:
                    raise
            time.sleep(pause)
            pause = min(pause * 1.8, 90.0)

    return run_undo



def _bounded(seconds: float, ctx) -> float:
    """A wait's deadline: ``seconds`` from now, never past the check's own budget."""
    left = ctx.time_left()
    return time.monotonic() + (seconds if left is None else max(0.0, min(seconds, left - 30)))


def _build_network(ctx, ec2):
    """A VPC with an internet gateway and two public subnets in distinct zones."""

    def spec(kind):
        return [{"ResourceType": kind, "Tags": [_TAG]}]

    vpc = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_patient(lambda: ec2.delete_vpc(VpcId=vpc), "DependencyViolation",
                            "InvalidVpcID.NotFound"))
    gw = ec2.create_internet_gateway(
        TagSpecifications=spec("internet-gateway"))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=gw),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=gw, VpcId=vpc)
    ctx.on_cleanup(_patient(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=gw, VpcId=vpc),
        "DependencyViolation", "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))
    rtb = ec2.create_route_table(
        VpcId=vpc, TagSpecifications=spec("route-table"))["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=rtb),
                             "InvalidRouteTableID.NotFound"))
    ec2.create_route(RouteTableId=rtb, DestinationCidrBlock="0.0.0.0/0", GatewayId=gw)

    zones = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(Filters=[
            {"Name": "state", "Values": ["available"]},
            {"Name": "zone-type", "Values": ["availability-zone"]},
        ])["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"an ALB needs two zones; {ctx.region} offers {zones!r}"
    subnets = []
    for index, zone in enumerate(zones[:2]):
        subnet = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.214.{16 * index}.0/20", AvailabilityZone=zone,
            TagSpecifications=spec("subnet"),
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_patient(lambda s=subnet: ec2.delete_subnet(SubnetId=s),
                                "DependencyViolation", "InvalidSubnetID.NotFound"))
        ec2.associate_route_table(RouteTableId=rtb, SubnetId=subnet)
        subnets.append(subnet)

    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-dereg-sg-"), Description="sim2real http from runner",
        VpcId=vpc, TagSpecifications=spec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(_patient(lambda: ec2.delete_security_group(GroupId=group),
                            "DependencyViolation", "InvalidGroup.NotFound"))
    ec2.authorize_security_group_ingress(GroupId=group, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
        "IpRanges": [{"CidrIp": cidr} for cidr in ctx.ingress_cidrs()],
    }])
    return subnets, group


def _function(ctx, iam, lam):
    """A function that answers every request with a fixed body and its own header."""
    name = ctx.unique_name("sim2real-dereg-fn-")[:64]
    role = ctx.unique_name("sim2real-dereg-role-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    package = io.BytesIO()
    with zipfile.ZipFile(package, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("fixed_reply.py", _HANDLER)
    # A just-created role is not yet assumable by Lambda; bounded retry on that refusal only.
    arn = None
    for _ in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="fixed_reply.handler", Code={"ZipFile": package.getvalue()},
                Timeout=10, MemorySize=128, Tags={_TAG["Key"]: _TAG["Value"]},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            time.sleep(2)
    assert arn is not None, f"function {name!r} was never created: the role stayed unassumable"
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _lb_state(elb, arn):
    """The load balancer's state code, or None once it no longer exists."""
    try:
        return elb.describe_load_balancers(LoadBalancerArns=[arn])["LoadBalancers"][0]["State"]["Code"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
            return None
        raise


def _settle(read, done, budget_s: float, what: str):
    """Read until ``done``, backing off from 2 s to 15 s between reads; raises past ``budget_s``."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _load_balancer(ctx, elb, subnets, group):
    """An internet-facing ALB whose teardown waits until it is gone."""
    name = ctx.unique_name("sim2real-dereg-")[:32].rstrip("-")
    lb = elb.create_load_balancer(
        Name=name, Subnets=subnets, SecurityGroups=[group], Scheme="internet-facing",
        Type="application", IpAddressType="ipv4", Tags=[_TAG],
    )["LoadBalancers"][0]
    arn = lb["LoadBalancerArn"]

    def drop() -> None:
        try:
            elb.delete_load_balancer(LoadBalancerArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return
            raise
        _settle(lambda: _lb_state(elb, arn), lambda state: state is None, 300.0,
                "the load balancer's delete")

    ctx.on_cleanup(drop)
    state = _settle(lambda: _lb_state(elb, arn), lambda s: s in ("active", "failed"),
                    _bounded(600.0, ctx) - time.monotonic(), "the load balancer's provisioning")
    assert state == "active", f"the load balancer settled in state {state!r}, not active"
    return arn, lb["DNSName"]


def _send(ctx, base: str):
    """One GET through the listener: (status, lower-cased headers, body), or None on transport error."""
    url, route = ctx.endpoint_route(base)
    parts = urllib.parse.urlsplit(url)
    conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=20)
    try:
        conn.request("GET", "/answer", headers=route)
        resp = conn.getresponse()
        headers = {name.lower(): value for name, value in resp.getheaders()}
        return resp.status, headers, resp.read().decode("utf-8", "replace")
    except OSError:
        return None
    finally:
        conn.close()


def _register(elb, tg_arn: str, fn_arn: str) -> None:
    """RegisterTargets, retried (bounded) only while the invoke grant propagates."""
    for attempt in range(10):
        try:
            elb.register_targets(TargetGroupArn=tg_arn, Targets=[{"Id": fn_arn}])
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2.0 * 1.5 ** attempt, 15.0))


def _served(reply) -> bool:
    return reply is not None and reply[0] == 200 and reply[2] == _SERVED


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Once its Lambda function is deregistered, an ALB listener forwarding to that target group
    answers with the load balancer's own 503; registering the function again restores its answer.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/lambda-functions.html
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")

    subnets, group = _build_network(ctx, ec2)
    fn_name, fn_arn = _function(ctx, iam, lam)
    lb_arn, dns = _load_balancer(ctx, elb, subnets, group)

    tg_arn = elb.create_target_group(
        Name=ctx.unique_name("sim2real-dereg-tg-")[:32].rstrip("-"), TargetType="lambda",
        Tags=[_TAG],
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(_patient(lambda: elb.delete_target_group(TargetGroupArn=tg_arn),
                            "ResourceInUse", "TargetGroupNotFound"))
    lam.add_permission(
        FunctionName=fn_name, StatementId="alb-invoke", Action="lambda:InvokeFunction",
        Principal="elasticloadbalancing.amazonaws.com", SourceArn=tg_arn,
        SourceAccount=ctx.account,
    )
    _register(elb, tg_arn, fn_arn)
    ctx.on_cleanup(_teardown(
        lambda: elb.deregister_targets(TargetGroupArn=tg_arn, Targets=[{"Id": fn_arn}]),
        "TargetGroupNotFound", "InvalidTarget"))
    listener_arn = elb.create_listener(
        LoadBalancerArn=lb_arn, Protocol="HTTP", Port=80,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg_arn}],
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_listener(ListenerArn=listener_arn),
                             "ListenerNotFound"))

    base = f"http://{dns}"

    # Control: the registered function answers once the new name resolves.
    reply = _settle(lambda: _send(ctx, base), _served, _bounded(300, ctx) - time.monotonic(),
                    "the registered function answering through the listener")
    assert reply[1].get("x-answered-by") == "function", (
        f"the function's X-Answered-By header did not reach the client: {reply[1]!r}"
    )

    # The one break: the function leaves the target group.
    elb.deregister_targets(TargetGroupArn=tg_arn, Targets=[{"Id": fn_arn}])
    listed = _settle(
        lambda: elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"],
        lambda rows: rows == [], _bounded(120, ctx) - time.monotonic(),
        "the deregistered function leaving DescribeTargetHealth")
    assert listed == [], f"the target group still lists targets: {listed!r}"
    refused = _settle(lambda: _send(ctx, base), lambda r: r is not None and r[0] == 503,
                      _bounded(120, ctx) - time.monotonic(),
                      "the listener noticing the empty target group")
    status, headers, body = refused
    assert status == 503, f"the empty target group answered {status!r}, expected 503: {body[:300]!r}"
    assert "x-answered-by" not in headers, (
        f"the 503 carried the function's own header, so the function answered it: {headers!r}"
    )
    assert headers.get("server") == "awselb/2.0", (
        f"the 503 was not generated by the load balancer; Server header {headers.get('server')!r}"
    )
    assert body == _UNAVAILABLE, f"the 503 body is not the load balancer's own page: {body!r}"

    # Registering the function again restores its answer through the same listener.
    _register(elb, tg_arn, fn_arn)
    relisted = _settle(
        lambda: [row["Target"]["Id"] for row in
                 elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]],
        bool, _bounded(120, ctx) - time.monotonic(),
        "the re-registered function appearing in DescribeTargetHealth")
    assert relisted == [fn_arn], (
        f"after re-registering, the target group lists {len(relisted)} target(s), "
        "not exactly the function"
    )
    again = _settle(lambda: _send(ctx, base), _served, _bounded(180, ctx) - time.monotonic(),
                    "the re-registered function answering through the listener")
    assert again[1].get("x-answered-by") == "function", (
        f"after re-registering, the function's header did not reach the client: {again[1]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
