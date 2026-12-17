"""alb-multi-value-headers-switch-lambda-event-arrays-and-repeated-reply-fields."""
from __future__ import annotations

import http.client
import io
import json
import time
import urllib.parse
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alb-multi-value-headers-switch-lambda-event-arrays-and-repeated-reply-fields"
GROUP = "data-plane"
SERVICES = ["elbv2", "lambda"]

_TAG_KEY = "sim2real"

# The function answers in whichever header form the event arrived in, echoing the event.
_HANDLER = (
    "import json\n"
    "def handler(event, context):\n"
    "    reply = {'statusCode': 200, 'statusDescription': '200 OK', 'isBase64Encoded': False,\n"
    "             'body': json.dumps(event)}\n"
    "    if 'multiValueHeaders' in event:\n"
    "        reply['multiValueHeaders'] = {'Content-Type': ['application/json'],\n"
    "                                      'Set-Cookie': ['flavor=oat', 'size=large']}\n"
    "    else:\n"
    "        reply['headers'] = {'Content-Type': 'application/json', 'Set-Cookie': 'flavor=oat'}\n"
    "    return reply\n"
)

_ASSUME_BY_LAMBDA = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _wait_for(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {budget_s}s, last read {value!r}")
        time.sleep(2)


def _retry_on(call, code: str, attempts: int = 10):
    """Call, retrying a propagation refusal ``code`` with backoff; any other error raises."""
    pause = 2.0
    for _ in range(attempts - 1):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    return call()


def _delete_with_backoff(delete, gone: str, busy: str, attempts: int = 10):
    """Delete, waiting out ``busy`` (a holder still releasing) with backoff; ``gone`` is done."""
    pause = 2.0
    for attempt in range(attempts):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone:
                return
            if code != busy or attempt == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 40.0)


def _echo_function(ctx) -> tuple[str, str]:
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-xsvc-fnrole-")[:64]
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_ASSUME_BY_LAMBDA,
                               Tags=[{"Key": _TAG_KEY, "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-xsvc-echo-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("app.py", _HANDLER)
    created = _retry_on(lambda: lam.create_function(
        FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="app.handler",
        Code={"ZipFile": archive.getvalue()}, Timeout=10, MemorySize=128,
        Tags={_TAG_KEY: CHECK},
    ), "InvalidParameterValueException")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _wait_for(lambda: lam.get_function_configuration(FunctionName=name)["State"],
              lambda s: s == "Active", budget_s=120, what="function becoming Active")
    return name, created["FunctionArn"]


def _alb_in_front_of(ctx, fn_name: str, fn_arn: str) -> tuple[str, str]:
    """An internet-facing ALB whose HTTP listener forwards to the function: its URL, target group."""
    elb, lam, ec2 = ctx.client("elbv2"), ctx.client("lambda"), ctx.client("ec2")
    tg_arn = elb.create_target_group(
        Name=ctx.unique_name("sim2real-xsvc-tg-")[:32].rstrip("-"), TargetType="lambda",
        Tags=[{"Key": _TAG_KEY, "Value": CHECK}],
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(lambda: _delete_with_backoff(
        lambda: elb.delete_target_group(TargetGroupArn=tg_arn), "TargetGroupNotFound",
        "ResourceInUse"))
    lam.add_permission(FunctionName=fn_name, StatementId="alb-invoke",
                       Action="lambda:InvokeFunction",
                       Principal="elasticloadbalancing.amazonaws.com",
                       SourceArn=tg_arn, SourceAccount=ctx.account)
    _retry_on(lambda: elb.register_targets(TargetGroupArn=tg_arn, Targets=[{"Id": fn_arn}]),
              "AccessDenied")

    net = ctx.network()
    zones = list(net.availability_zones)[:2]
    assert len(zones) == 2, f"an ALB needs two zones; the network offers {zones!r}"
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-albsg-"), VpcId=net.vpc_id,
        Description="sim2real ALB listener reachable from the runner only",
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": _TAG_KEY, "Value": CHECK}]}],
    )["GroupId"]
    # The ALB's network interfaces keep the group busy for a while after the ALB is deleted.
    ctx.on_cleanup(lambda: _delete_with_backoff(
        lambda: ec2.delete_security_group(GroupId=sg), "InvalidGroup.NotFound",
        "DependencyViolation"))
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
        "IpRanges": [{"CidrIp": cidr} for cidr in ctx.ingress_cidrs()],
    }])

    lb = elb.create_load_balancer(
        Name=ctx.unique_name("sim2real-xsvc-alb-")[:32].rstrip("-"), Type="application",
        Scheme="internet-facing", SecurityGroups=[sg],
        Subnets=[net.subnets[z] for z in zones], Tags=[{"Key": _TAG_KEY, "Value": CHECK}],
    )["LoadBalancers"][0]
    lb_arn = lb["LoadBalancerArn"]

    def drop_lb() -> None:
        try:
            elb.delete_load_balancer(LoadBalancerArn=lb_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return
            raise
        deadline = time.monotonic() + 300
        while time.monotonic() < deadline:
            try:
                elb.describe_load_balancers(LoadBalancerArns=[lb_arn])
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                    return
                raise
            time.sleep(2)
        raise AssertionError("load balancer still listed 300 s after its delete")

    ctx.on_cleanup(drop_lb)
    _wait_for(
        lambda: elb.describe_load_balancers(LoadBalancerArns=[lb_arn])["LoadBalancers"][0]["State"],
        lambda s: s["Code"] == "active", budget_s=600, what="ALB becoming active",
    )
    listener = elb.create_listener(
        LoadBalancerArn=lb_arn, Protocol="HTTP", Port=80,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg_arn}],
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_listener(ListenerArn=listener),
                             "ListenerNotFound"))
    return ctx.endpoint_url(lb["DNSName"], scheme="http"), tg_arn


def _get_with_repeats(base: str):
    """GET with a repeated query key and a repeated header; ``(status, set-cookies, body)``."""
    parts = urllib.parse.urlsplit(base)
    conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=20)
    try:
        conn.putrequest("GET", "/menu?pick=first&pick=second")
        conn.putheader("X-Choice", "one")
        conn.putheader("X-Choice", "two")
        conn.endheaders()
        reply = conn.getresponse()
        return reply.status, reply.headers.get_all("Set-Cookie") or [], reply.read()
    finally:
        conn.close()


def _exchange(base: str, multi: bool):
    """The event and Set-Cookie fields once the ALB serves the ``multi`` header form."""

    def attempt():
        try:
            status, cookies, body = _get_with_repeats(base)
        except OSError as exc:  # the ALB's DNS name resolves a little after it turns active
            return ("unreachable", repr(exc))
        if status != 200:
            return (status, body[:200])
        return (status, cookies, json.loads(body))

    form = "multi-value" if multi else "single-value"
    got = _wait_for(attempt, lambda r: r[0] == 200 and ("multiValueHeaders" in r[2]) == multi,
                    budget_s=300, what=f"the {form} event form")
    return got[2], got[1]


def _set_multi_value(elb, tg_arn: str, enabled: str) -> None:
    elb.modify_target_group_attributes(TargetGroupArn=tg_arn, Attributes=[
        {"Key": "lambda.multi_value_headers.enabled", "Value": enabled}])
    attrs = {a["Key"]: a["Value"] for a in
             elb.describe_target_group_attributes(TargetGroupArn=tg_arn)["Attributes"]}
    assert attrs.get("lambda.multi_value_headers.enabled") == enabled, (
        f"lambda.multi_value_headers.enabled reads {attrs.get('lambda.multi_value_headers.enabled')!r}"
        f" after setting {enabled!r}"
    )


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Without multi-value headers an ALB gives its Lambda target only the last value of a repeated
    query key or header and sends one Set-Cookie; once enabled the event carries every value as an
    array and each multiValueHeaders entry reaches the client as its own header field.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/lambda-functions.html
    """
    elb = ctx.client("elbv2")
    fn_name, fn_arn = _echo_function(ctx)
    base, tg_arn = _alb_in_front_of(ctx, fn_name, fn_arn)

    event, cookies = _exchange(base, multi=False)
    assert event.get("queryStringParameters") == {"pick": "second"}, (
        f"single-value query was {event.get('queryStringParameters')!r}, expected the last value"
    )
    assert event.get("headers", {}).get("x-choice") == "two", (
        f"single-value x-choice header was {event.get('headers', {}).get('x-choice')!r}"
    )
    assert "multiValueQueryStringParameters" not in event, sorted(event)
    assert cookies == ["flavor=oat"], f"single-value reply carried Set-Cookie fields {cookies!r}"

    _set_multi_value(elb, tg_arn, "true")
    event, cookies = _exchange(base, multi=True)
    assert event.get("multiValueQueryStringParameters") == {"pick": ["first", "second"]}, (
        f"multi-value query was {event.get('multiValueQueryStringParameters')!r}"
    )
    assert event["multiValueHeaders"].get("x-choice") == ["one", "two"], (
        f"multi-value x-choice header was {event['multiValueHeaders'].get('x-choice')!r}"
    )
    assert "headers" not in event and "queryStringParameters" not in event, sorted(event)
    # The ALB may reorder the header fields it sends, so the cookies compare as a set.
    assert sorted(cookies) == ["flavor=oat", "size=large"], (
        f"multi-value reply carried Set-Cookie fields {cookies!r}"
    )

    _set_multi_value(elb, tg_arn, "false")
    event, cookies = _exchange(base, multi=False)
    assert event.get("queryStringParameters") == {"pick": "second"}, (
        f"query after disabling was {event.get('queryStringParameters')!r}"
    )
    assert cookies == ["flavor=oat"], f"reply after disabling carried Set-Cookie fields {cookies!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
