"""lambda-target-event-carries-the-raw-request-and-switches-to-multi-value-fields."""
from __future__ import annotations

import io
import json
import time
import urllib.error
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-target-event-carries-the-raw-request-and-switches-to-multi-value-fields"
GROUP = "cross-service"
SERVICES = ["elbv2", "lambda"]

_LABEL = [{"Key": "sim2real", "Value": "elbv2-lambda-event-shape"}]

_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})

# The function answers with the event it was handed, so the client reads exactly what the
# load balancer passed in. In multi-value mode the answer must use multiValueHeaders too.
_HANDLER = '''
import json


def handler(event, context):
    body = json.dumps(event, sort_keys=True)
    if "multiValueHeaders" in event:
        return {"statusCode": 200, "statusDescription": "200 OK", "isBase64Encoded": False,
                "multiValueHeaders": {"Content-Type": ["application/json"]}, "body": body}
    return {"statusCode": 200, "statusDescription": "200 OK", "isBase64Encoded": False,
            "headers": {"Content-Type": "application/json"}, "body": body}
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


def _send(ctx, url, data, headers):
    req = urllib.request.Request(ctx.endpoint_url(url), data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode(errors="replace")
    except (urllib.error.URLError, OSError) as exc:
        return None, f"{type(exc).__name__}: {exc}"


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An ALB hands its Lambda target the request as JSON: method, path, raw query, headers, body and
    the target group ARN; turning on multi-value headers swaps in arrays that keep every repeat.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/lambda-functions.html
    """
    elb = ctx.client("elbv2")
    net = ctx.network()
    fn_name, fn_arn = _function(ctx)
    gid = _security_group(ctx, net.vpc_id)
    lb_arn, dns = _load_balancer(ctx, net.subnet_ids, gid)

    tg_name = ctx.unique_name("sim2real-xsvc-tg-")
    tg_arn = elb.create_target_group(Name=tg_name, TargetType="lambda",
                                     Tags=_LABEL)["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_target_group(TargetGroupArn=tg_arn),
                             "TargetGroupNotFound"))
    _register(ctx, tg_arn, fn_name, fn_arn)
    listener = elb.create_listener(
        LoadBalancerArn=lb_arn, Protocol="HTTP", Port=80,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg_arn}])["Listeners"][0]
    ctx.on_cleanup(_teardown(lambda: elb.delete_listener(ListenerArn=listener["ListenerArn"]),
                             "ListenerNotFound"))

    marker = ctx.unique_name("probe-")
    path = f"/{marker}/echo"
    url = f"http://{dns}{path}?alpha=1&dup=first&dup=second&enc=a%20b"
    payload = json.dumps({"marker": marker}).encode()
    headers = {"Content-Type": "application/json", "X-Probe": marker}

    status, text = _until(ctx, lambda: _send(ctx, url, payload, headers),
                          lambda r: r[0] == 200, "the listener serving the Lambda target",
                          budget_s=300, pause_s=2)
    event = json.loads(text)
    assert event["requestContext"] == {"elb": {"targetGroupArn": tg_arn}}, (
        f"requestContext is {event['requestContext']!r}, expected only the target group's ARN")
    assert (event["httpMethod"], event["path"]) == ("POST", path), (
        f"method and path are {(event['httpMethod'], event['path'])!r}, expected {('POST', path)!r}")
    assert event["queryStringParameters"] == {"alpha": "1", "dup": "second", "enc": "a%20b"}, (
        f"queryStringParameters is {event['queryStringParameters']!r}: expected the last 'dup' "
        f"value and 'enc' still URL-encoded")
    hdrs = event["headers"]
    assert hdrs["x-probe"] == marker, f"x-probe header is {hdrs.get('x-probe')!r}, expected {marker!r}"
    assert (hdrs["x-forwarded-proto"], hdrs["x-forwarded-port"]) == ("http", "80"), (
        f"forwarding headers are {(hdrs.get('x-forwarded-proto'), hdrs.get('x-forwarded-port'))!r}")
    assert hdrs["x-amzn-trace-id"].startswith("Root="), (
        f"x-amzn-trace-id is {hdrs.get('x-amzn-trace-id')!r}, expected a Root= trace id")
    assert (event["isBase64Encoded"], event["body"]) == (False, payload.decode()), (
        f"body arrived as {(event['isBase64Encoded'], event['body'])!r}, expected the JSON as sent")
    assert "multiValueHeaders" not in event and "multiValueQueryStringParameters" not in event, (
        f"multi-value fields appeared with the attribute off: {sorted(event)!r}")

    elb.modify_target_group_attributes(
        TargetGroupArn=tg_arn,
        Attributes=[{"Key": "lambda.multi_value_headers.enabled", "Value": "true"}])
    attrs = {a["Key"]: a["Value"] for a in
             elb.describe_target_group_attributes(TargetGroupArn=tg_arn)["Attributes"]}
    assert attrs["lambda.multi_value_headers.enabled"] == "true", (
        f"lambda.multi_value_headers.enabled reads {attrs.get('lambda.multi_value_headers.enabled')!r}")

    status, text = _until(
        ctx, lambda: _send(ctx, url, payload, headers),
        lambda r: r[0] == 200 and "multiValueHeaders" in json.loads(r[1]),
        "events arriving in multi-value form", budget_s=120, pause_s=2)
    event = json.loads(text)
    assert event["multiValueQueryStringParameters"] == {
        "alpha": ["1"], "dup": ["first", "second"], "enc": ["a%20b"]}, (
        f"multiValueQueryStringParameters is {event['multiValueQueryStringParameters']!r}")
    assert event["multiValueHeaders"]["x-probe"] == [marker], (
        f"multiValueHeaders x-probe is {event['multiValueHeaders'].get('x-probe')!r}")
    assert "headers" not in event and "queryStringParameters" not in event, (
        f"single-value fields remained in multi-value mode: {sorted(event)!r}")
    assert event["requestContext"] == {"elb": {"targetGroupArn": tg_arn}}, (
        f"requestContext in multi-value mode is {event['requestContext']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
