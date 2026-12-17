"""alb-passes-csv-html-javascript-and-xml-bodies-to-lambda-unencoded."""
from __future__ import annotations

import base64
import http.client
import io
import json
import time
import urllib.parse
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alb-passes-csv-html-javascript-and-xml-bodies-to-lambda-unencoded"
GROUP = "data-plane"
SERVICES = ["elbv2", "lambda"]

_TAG_KEY = "sim2real"
_PAYLOAD = b"<row id=\"7\">alpha,beta;gamma</row>"

# The function hands back the event the load balancer built, so the client can read it.
_HANDLER = (
    "import json\n"
    "def handler(event, context):\n"
    "    return {'statusCode': 200, 'statusDescription': '200 OK', 'isBase64Encoded': False,\n"
    "            'headers': {'Content-Type': 'application/json'}, 'body': json.dumps(event)}\n"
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


def _alb_in_front_of(ctx, fn_name: str, fn_arn: str) -> str:
    """An internet-facing ALB whose HTTP listener forwards to the function; returns its base URL."""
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
    return ctx.endpoint_url(lb["DNSName"], scheme="http")


def _post(base: str, path: str, content_type: str) -> tuple[int, bytes]:
    parts = urllib.parse.urlsplit(base)
    conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=20)
    try:
        conn.request("POST", path, body=_PAYLOAD,
                     headers={"Content-Type": content_type, "Accept": "application/json"})
        reply = conn.getresponse()
        return reply.status, reply.read()
    finally:
        conn.close()


def _event_for(base: str, content_type: str) -> dict:
    """POST the payload with ``content_type`` and return the event the function received."""

    def attempt():
        try:
            return _post(base, "/ingest", content_type)
        except OSError as exc:  # the ALB's DNS name resolves a little after it turns active
            return ("unreachable", repr(exc))

    status, body = _wait_for(attempt, lambda r: r[0] == 200, budget_s=300,
                             what=f"a 200 for a {content_type} POST")
    return json.loads(body)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """With no Content-Encoding, an ALB hands text/csv, text/html, application/javascript and
    application/xml bodies to its Lambda target verbatim with isBase64Encoded false, while the same
    bytes sent as application/octet-stream arrive base64-encoded.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/lambda-functions.html
    """
    fn_name, fn_arn = _echo_function(ctx)
    base = _alb_in_front_of(ctx, fn_name, fn_arn)

    for content_type in ("text/csv", "text/html", "application/javascript", "application/xml"):
        event = _event_for(base, content_type)
        assert event.get("isBase64Encoded") is False, (
            f"a {content_type} body arrived with isBase64Encoded={event.get('isBase64Encoded')!r}"
        )
        assert event.get("body") == _PAYLOAD.decode(), (
            f"a {content_type} body arrived as {event.get('body')!r}, sent {_PAYLOAD.decode()!r}"
        )
        assert event.get("httpMethod") == "POST" and event.get("path") == "/ingest", (
            f"event method/path were {event.get('httpMethod')!r} {event.get('path')!r}"
        )
        assert event.get("headers", {}).get("content-type") == content_type, (
            f"event content-type header was {event.get('headers', {}).get('content-type')!r}"
        )

    # Contrast: the same bytes under a binary type are base64-encoded for the function.
    binary = _event_for(base, "application/octet-stream")
    assert binary.get("isBase64Encoded") is True, (
        f"an octet-stream body arrived with isBase64Encoded={binary.get('isBase64Encoded')!r}"
    )
    decoded = base64.b64decode(binary.get("body") or "")
    assert decoded == _PAYLOAD, f"the octet-stream body decodes to {decoded!r}, sent {_PAYLOAD!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
