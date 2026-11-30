"""alb-health-check-invokes-the-alias-registered-as-lambda-target."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alb-health-check-invokes-the-alias-registered-as-lambda-target"
GROUP = "lambda-target"
SERVICES = ["elbv2", "lambda"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_PROBE_PATH = "/probe-status"

# The published version answers 200 only to a health-check event for its own target group;
# any other event, or an invocation of the unpublished code, answers 500.
_PUBLISHED_SRC = f'''
import os


def handler(event, context):
    elb = (event.get("requestContext") or {{}}).get("elb") or {{}}
    agent = (event.get("headers") or {{}}).get("user-agent")
    good = (
        elb.get("targetGroupArn") == os.environ["EXPECTED_TG"]
        and agent == "ELB-HealthChecker/2.0"
        and event.get("path") == "{_PROBE_PATH}"
        and event.get("httpMethod") == "GET"
    )
    return {{"statusCode": 200 if good else 500, "isBase64Encoded": False,
            "headers": {{"Content-Type": "text/plain"}}, "body": "published"}}
'''
_DRAFT_SRC = '''
def handler(event, context):
    return {"statusCode": 500, "isBase64Encoded": False,
            "headers": {"Content-Type": "text/plain"}, "body": "draft"}
'''


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _create_function(lam, name: str, role_arn: str) -> str:
    """Create the function, waiting out the new role's propagation with a bounded retry."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip(_PUBLISHED_SRC)}, Timeout=5, MemorySize=128,
                Environment={"Variables": {"EXPECTED_TG": "unset"}},
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("the new execution role never became assumable by Lambda")


def _delete_load_balancer(elb, arn: str) -> None:
    elb.delete_load_balancer(LoadBalancerArn=arn)
    elb.get_waiter("load_balancers_deleted").wait(
        LoadBalancerArns=[arn], WaiterConfig={"Delay": 2, "MaxAttempts": 100})


def _delete_security_group(ec2, group_id: str) -> None:
    """Delete the group once the load balancer's interfaces have released it."""
    for attempt in range(12):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation":
                raise
            time.sleep(min(2 ** attempt, 30))
    raise AssertionError(f"security group {group_id!r} still in use after bounded retries")


def _register_when_granted(elb, tg_arn: str, target_id: str) -> None:
    """Register once the alias policy has propagated, with a bounded retry."""
    for attempt in range(8):
        try:
            elb.register_targets(TargetGroupArn=tg_arn, Targets=[{"Id": target_id}])
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("registration was still refused after the invoke permission was added")


def _target_health(elb, tg_arn: str) -> list:
    return elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Lambda target registered by alias ARN is health-checked through that alias: the ALB
    invokes the aliased version with an ELB-HealthChecker GET for its own target group.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/lambda-functions.html
    """
    iam, lam, elb = ctx.client("iam"), ctx.client("lambda"), ctx.client("elbv2")
    ec2, logs = ctx.client("ec2"), ctx.client("logs")
    fn = ctx.unique_name("sim2real-xsvc-albhc-")
    tg_name = ctx.unique_name("sim2real-hc-")[:32]
    lb_name = ctx.unique_name("sim2real-hclb-")[:32]

    role = ctx.unique_name("sim2real-xsvc-albhc-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})

    tg = elb.create_target_group(
        Name=tg_name, TargetType="lambda", HealthCheckEnabled=True, HealthCheckPath=_PROBE_PATH,
        HealthCheckIntervalSeconds=10, HealthCheckTimeoutSeconds=5, HealthyThresholdCount=2,
        UnhealthyThresholdCount=2, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TargetGroups"][0]
    tg_arn = tg["TargetGroupArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_target_group(TargetGroupArn=tg_arn),
                             "TargetGroupNotFound"))

    # Version 1 knows its target group; $LATEST then moves on to code that always answers 500.
    lam.update_function_configuration(FunctionName=fn,
                                      Environment={"Variables": {"EXPECTED_TG": tg_arn}})
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})
    version = lam.publish_version(FunctionName=fn)["Version"]
    alias_arn = lam.create_alias(FunctionName=fn, Name="serving", FunctionVersion=version)["AliasArn"]
    lam.update_function_code(FunctionName=fn, ZipFile=_zip(_DRAFT_SRC))
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})

    # The two qualifiers really differ: a direct invoke of each shows which code it runs.
    via_alias = json.loads(lam.invoke(FunctionName=alias_arn, Payload=b"{}")["Payload"].read())
    via_latest = json.loads(lam.invoke(FunctionName=fn_arn, Payload=b"{}")["Payload"].read())
    assert (via_alias["body"], via_latest["body"]) == ("published", "draft"), (
        f"alias answered {via_alias!r}, $LATEST answered {via_latest!r}")

    lam.add_permission(FunctionName=fn, Qualifier="serving", StatementId="alb-health",
                       Action="lambda:InvokeFunction",
                       Principal="elasticloadbalancing.amazonaws.com",
                       SourceArn=tg_arn, SourceAccount=ctx.account)
    _register_when_granted(elb, tg_arn, alias_arn)
    ctx.on_cleanup(_teardown(
        lambda: elb.deregister_targets(TargetGroupArn=tg_arn, Targets=[{"Id": alias_arn}]),
        "TargetGroupNotFound", "InvalidTarget"))

    net = ctx.network()
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-albhc-sg-"), VpcId=net.vpc_id,
        Description="sim2real internal load balancer with no ingress",
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_security_group(ec2, sg_id))
    ec2.revoke_security_group_egress(GroupId=sg_id, IpPermissions=[
        {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])

    lb_arn = elb.create_load_balancer(
        Name=lb_name, Subnets=net.subnet_ids[:2], SecurityGroups=[sg_id], Scheme="internal",
        Type="application", IpAddressType="ipv4", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(_teardown(lambda: _delete_load_balancer(elb, lb_arn), "LoadBalancerNotFound"))
    listener_arn = elb.create_listener(
        LoadBalancerArn=lb_arn, Protocol="HTTP", Port=80,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg_arn}],
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_listener(ListenerArn=listener_arn),
                             "ListenerNotFound"))

    budget = min(600.0, _wait_budget(ctx, 120.0, 600.0))
    deadline = time.monotonic() + budget
    health = _target_health(elb, tg_arn)
    while not (len(health) == 1 and health[0]["TargetHealth"]["State"] == "healthy"):
        assert time.monotonic() < deadline, (
            f"health check through the alias did not pass within {budget:.0f}s; "
            f"last read {[h['TargetHealth'] for h in health]!r}")
        time.sleep(2)
        health = _target_health(elb, tg_arn)

    target = health[0]["Target"]
    assert target["Id"] == alias_arn, f"registered target id has shape {target['Id'][-20:]!r}"
    assert "Port" not in target, f"a Lambda target carries no port, got {target['Port']!r}"

    tg_now = elb.describe_target_groups(TargetGroupArns=[tg_arn])["TargetGroups"][0]
    assert tg_now["LoadBalancerArns"] == [lb_arn], (
        f"target group lists {len(tg_now['LoadBalancerArns'])} load balancer(s), expected its own one")

    # The load balancer and its interfaces go before the cleanup budget starts.
    elb.delete_listener(ListenerArn=listener_arn)
    _delete_load_balancer(elb, lb_arn)
    _delete_security_group(ec2, sg_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
