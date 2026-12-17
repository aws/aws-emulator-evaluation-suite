"""lambda-target-response-without-a-body-is-served-with-its-status-and-headers."""
from __future__ import annotations

import io
import json
import time
import urllib.error
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-target-response-without-a-body-is-served-with-its-status-and-headers"
GROUP = "cross-service"
SERVICES = ["elbv2", "lambda"]

_LABEL = [{"Key": "sim2real", "Value": "elbv2-lambda-bodyless"}]

_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})

# Both answers carry the status, encoding flag and headers; only /with-body adds a body. The marker
# header echoes the request's token so the client can tell which invocation answered.
_HANDLER = '''
def handler(event, context):
    token = (event.get("queryStringParameters") or {}).get("token", "")
    answer = {"statusCode": 202, "statusDescription": "202 Accepted", "isBase64Encoded": False,
              "headers": {"X-Answer-Token": token}}
    if event["path"].endswith("/with-body"):
        answer["headers"]["Content-Type"] = "text/plain"
        answer["body"] = "accepted:" + token
    return answer
'''


def _teardown(undo, *gone):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return _run


def _until(ctx, read, done, what, budget_s=300.0, pause_s=2.0):
    """Re-read until ``done(value)``; raises naming ``what`` and the last value when time is up."""
    left = ctx.time_left()
    end = time.monotonic() + (budget_s if left is None else max(5.0, min(budget_s, left - 30)))
    value = read()
    while not done(value):
        if time.monotonic() > end:
            raise AssertionError(f"{what}: still not reached; last read {value!r}")
        time.sleep(pause_s)
        value = read()
    return value


def _reap_log_group(logs, name, reads=3, budget_s=120.0):
    """Delete the function's log group until several reads in a row find it gone."""
    end = time.monotonic() + budget_s
    clean = 0
    while clean < reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < reads:
            if time.monotonic() > end:
                raise AssertionError(f"log group {name} kept coming back for {budget_s}s")
            time.sleep(2)


def _function(ctx):
    """A python function behind a role with no permissions: it needs none to answer."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-xsvc-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_ASSUME,
                               Tags=_LABEL)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-xsvc-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("index.py", _HANDLER)

    def _create():
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": archive.getvalue()}, Timeout=10, MemorySize=128,
                Tags={t["Key"]: t["Value"] for t in _LABEL})
        except ClientError as exc:
            # A just-created role is not assumable by Lambda until it propagates.
            if exc.response["Error"]["Code"] == "InvalidParameterValueException":
                return None
            raise

    made = _until(ctx, _create, lambda r: r is not None, "the new role becoming usable",
                  budget_s=120, pause_s=5)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _until(ctx, lambda: lam.get_function_configuration(FunctionName=name)["State"],
           lambda s: s == "Active", f"function {name} becoming Active")
    return name, made["FunctionArn"]


def _no_enis(ec2, group_id):
    return not ec2.describe_network_interfaces(
        Filters=[{"Name": "group-id", "Values": [group_id]}])["NetworkInterfaces"]


def _security_group(ctx, vpc_id):
    ec2 = ctx.client("ec2")
    gid = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-sg-"), VpcId=vpc_id,
        Description="sim2real http listener for a lambda target",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _LABEL}])["GroupId"]

    def _drop():
        # The load balancer's network interfaces leave the group a while after it is deleted.
        _until(ctx, lambda: _no_enis(ec2, gid), bool, f"interfaces leaving {gid}",
               budget_s=600, pause_s=10)
        ec2.delete_security_group(GroupId=gid)

    ctx.on_cleanup(_teardown(_drop, "InvalidGroup.NotFound"))
    ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
        "IpRanges": [{"CidrIp": c} for c in ctx.ingress_cidrs()]}])
    return gid


def _load_balancer(ctx, subnet_ids, group_id):
    elb = ctx.client("elbv2")
    lb = elb.create_load_balancer(
        Name=ctx.unique_name("sim2real-xsvc-lb-"), Type="application",
        Scheme="internet-facing", Subnets=subnet_ids[:2], SecurityGroups=[group_id],
        Tags=_LABEL)["LoadBalancers"][0]
    arn = lb["LoadBalancerArn"]

    def _absent():
        try:
            elb.describe_load_balancers(LoadBalancerArns=[arn])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return True
            raise
        return False

    def _drop():
        elb.delete_load_balancer(LoadBalancerArn=arn)
        _until(ctx, _absent, bool, "the load balancer disappearing", budget_s=300, pause_s=5)

    ctx.on_cleanup(_teardown(_drop, "LoadBalancerNotFound"))
    _until(
        ctx, lambda: elb.describe_load_balancers(LoadBalancerArns=[arn])["LoadBalancers"][0]["State"],
        lambda s: s["Code"] == "active", "the load balancer becoming active",
        budget_s=600, pause_s=2)
    return arn, lb["DNSName"]


def _register(ctx, tg_arn, fn_name, fn_arn):
    elb, lam = ctx.client("elbv2"), ctx.client("lambda")
    lam.add_permission(FunctionName=fn_name, StatementId="alb-invoke",
                       Action="lambda:InvokeFunction",
                       Principal="elasticloadbalancing.amazonaws.com", SourceArn=tg_arn)
    for attempt in range(10):
        try:
            elb.register_targets(TargetGroupArn=tg_arn, Targets=[{"Id": fn_arn}])
            return
        except ClientError as exc:
            # The invoke grant is checked at registration and takes a moment to propagate.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 15))


def _get(ctx, url):
    """(status, headers, body bytes) of one GET; a transport failure reads as status None."""
    try:
        with urllib.request.urlopen(ctx.endpoint_url(url), timeout=20) as resp:
            return resp.status, resp.headers, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read()
    except (urllib.error.URLError, OSError) as exc:
        return None, None, f"{type(exc).__name__}: {exc}".encode()


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Lambda target may omit the body: the ALB still returns the function's status code and
    headers with an empty, zero-length body, while the same answer with a body carries it.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/lambda-functions.html
    """
    elb = ctx.client("elbv2")
    net = ctx.network()
    fn_name, fn_arn = _function(ctx)
    gid = _security_group(ctx, net.vpc_id)
    lb_arn, dns = _load_balancer(ctx, net.subnet_ids, gid)

    tg_arn = elb.create_target_group(Name=ctx.unique_name("sim2real-xsvc-tg-"),
                                     TargetType="lambda",
                                     Tags=_LABEL)["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_target_group(TargetGroupArn=tg_arn),
                             "TargetGroupNotFound"))
    _register(ctx, tg_arn, fn_name, fn_arn)
    listener = elb.create_listener(
        LoadBalancerArn=lb_arn, Protocol="HTTP", Port=80,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg_arn}])["Listeners"][0]
    ctx.on_cleanup(_teardown(lambda: elb.delete_listener(ListenerArn=listener["ListenerArn"]),
                             "ListenerNotFound"))

    # Control: the answer with a body reaches the client whole.
    token = ctx.unique_name("t")
    status, headers, body = _until(
        ctx, lambda: _get(ctx, f"http://{dns}/with-body?token={token}"),
        lambda r: r[0] == 202, "the listener serving the Lambda target", budget_s=300, pause_s=2)
    assert (headers["X-Answer-Token"], body) == (token, f"accepted:{token}".encode()), (
        f"the answer with a body arrived as {(headers['X-Answer-Token'], body)!r}")

    second = ctx.unique_name("t")
    status, headers, body = _get(ctx, f"http://{dns}/no-body?token={second}")
    assert status == 202, (
        f"the body-less answer arrived as HTTP {status} ({body[:200]!r}), expected the function's 202")
    assert headers["X-Answer-Token"] == second, (
        f"X-Answer-Token is {headers['X-Answer-Token']!r}, expected this request's {second!r}")
    assert body == b"", f"the body-less answer carried a body {body[:200]!r}"
    assert headers["Content-Length"] == "0", (
        f"Content-Length is {headers['Content-Length']!r}, expected the computed '0'")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
