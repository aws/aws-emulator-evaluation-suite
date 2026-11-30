"""http-header-condition-matches-values-case-insensitively."""
from __future__ import annotations

import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-header-condition-matches-values-case-insensitively"
GROUP = "data-plane"
SERVICES = ['elbv2']

# ===== helpers =====
_THROTTLE_CODES = frozenset({
    "Throttling", "ThrottlingException", "RequestLimitExceeded",
    "RequestThrottled", "TooManyRequestsException",
})

_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]


def _retry_throttled(fn, attempts=5):
    delays = [3, 6, 12, 24, 30]
    last = None
    for i in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") not in _THROTTLE_CODES:
                raise
            last = exc
            time.sleep(delays[min(i, len(delays) - 1)])
    raise last


def _poll_until(probe, predicate, *, timeout_s=60, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _delete_retrying(fn, *, gone, busy=(), timeout_s=0):
    """Teardown delete: done on success or a `gone` code; retries a `busy` code every 2 s while a
    dependency is released, up to timeout_s; raises every other failure."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code in gone:
                return
            if code not in busy or time.monotonic() >= deadline:
                raise
        time.sleep(2)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _http(ctx, url, *, method="GET", headers=None, data=None, timeout=20):
    _url, _route = ctx.endpoint_route(url)
    req = urllib.request.Request(_url, method=method, data=data, headers={**(headers or {}), **_route})
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.headers, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read().decode("utf-8", "replace")


def _vpc_and_subnets(ctx, num_subnets=2):
    ec2 = ctx.client("ec2")
    net = ctx.network()
    subnets = ec2.describe_subnets(Filters=[
        {"Name": "vpc-id", "Values": [net.vpc_id]},
        {"Name": "subnet-id", "Values": net.subnet_ids},
    ])["Subnets"]
    per_az = {}
    for sub in sorted(subnets, key=lambda s: s["SubnetId"]):
        per_az.setdefault(sub["AvailabilityZone"], sub["SubnetId"])
    subnet_ids = [per_az[az] for az in sorted(per_az)][:num_subnets]
    assert len(subnet_ids) == num_subnets, (
        f"the run's network {net.vpc_id} exposes {len(subnet_ids)} AZ subnets, need {num_subnets}"
    )
    return net.vpc_id, subnet_ids


def _open_http_sg(ctx, vpc_id, port=80):
    ec2 = ctx.client("ec2")
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real elbv2 data-plane ingress",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": list(_TAGS)}],
    )["GroupId"]

    def _drop_sg():
        # The ALB's ENIs hold this group for a while after the load balancer is gone.
        _delete_retrying(lambda: ec2.delete_security_group(GroupId=sg_id),
                         gone={"InvalidGroup.NotFound"}, busy={"DependencyViolation"}, timeout_s=300)

    ctx.on_cleanup(_drop_sg)
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[{
            "IpProtocol": "tcp", "FromPort": port, "ToPort": port,
            "IpRanges": [{"CidrIp": c} for c in ctx.ingress_cidrs()],
        }],
    )
    return sg_id


def _create_active_alb(ctx, subnet_ids, sg_id):
    """Billable resource: waited teardown registered AT CREATION (cleanups run LIFO)."""
    elb = ctx.client("elbv2")
    name = ctx.unique_name("sim2real-behav-lb-")[:32].rstrip("-")
    lb = _retry_throttled(lambda: elb.create_load_balancer(
        Name=name, Subnets=subnet_ids, SecurityGroups=[sg_id], Type="application",
        Scheme="internet-facing", Tags=list(_TAGS),
    ))["LoadBalancers"][0]
    arn = lb["LoadBalancerArn"]

    def _drop_lb():
        try:
            elb.delete_load_balancer(LoadBalancerArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
                raise
            return
        for _ in range(90):
            try:
                elb.describe_load_balancers(LoadBalancerArns=[arn])
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
                    raise
                return
            time.sleep(2)

    ctx.on_cleanup(_drop_lb)
    lb = _poll_until(
        lambda: elb.describe_load_balancers(LoadBalancerArns=[arn])["LoadBalancers"][0],
        lambda x: x["State"]["Code"] in ("active", "active_impaired", "failed"),
        timeout_s=600, interval_s=10, description="load balancer reaching a terminal provisioning state",
    )
    assert lb["State"]["Code"] == "active", f"load balancer state {lb['State']!r}, expected active"
    return lb


def _create_listener(ctx, lb_arn, default_actions, port=80):
    elb = ctx.client("elbv2")
    listener = _retry_throttled(lambda: elb.create_listener(
        LoadBalancerArn=lb_arn, Protocol="HTTP", Port=port, DefaultActions=default_actions,
    ))["Listeners"][0]
    arn = listener["ListenerArn"]
    ctx.on_cleanup(lambda: _delete_retrying(lambda: elb.delete_listener(ListenerArn=arn),
                                            gone={"ListenerNotFound"}))
    return listener


def _fixed(body, status="200"):
    return [{"Type": "fixed-response", "FixedResponseConfig": {
        "StatusCode": status, "ContentType": "text/plain", "MessageBody": body}}]


def _create_rule(ctx, listener_arn, priority, conditions, actions):
    elb = ctx.client("elbv2")
    rule = _retry_throttled(lambda: elb.create_rule(
        ListenerArn=listener_arn, Priority=priority, Conditions=conditions,
        Actions=actions, Tags=list(_TAGS),
    ))["Rules"][0]
    arn = rule["RuleArn"]
    ctx.on_cleanup(lambda: _delete_retrying(lambda: elb.delete_rule(RuleArn=arn), gone={"RuleNotFound"}))
    return rule


def _wait_for_body(ctx, url, expected, *, timeout_s=300, headers=None):
    """Poll until the load balancer serves exactly `expected` (status, body).

    A configuration change reaches the data plane asynchronously, so readiness is polled; the
    poll is BOUNDED so a load balancer that never serves fails instead of hanging.
    """
    seen = []

    def probe():
        try:
            status, _hdrs, body = _http(ctx, url, headers=headers)
        except (urllib.error.URLError, OSError) as exc:
            seen.append(f"<transport: {exc}>")
            return None
        seen.append(f"{status}:{body.strip()[:40]}")
        return (status, body.strip())

    return _poll_until(
        probe, lambda r: r == expected, timeout_s=timeout_s, interval_s=5,
        description=f"load balancer serving {expected!r} at {url} (observed: {seen[-8:]})",
    )

# ===== end helpers =====


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An http-header rule condition compares the header value case-insensitively, so a request
    sending the value in another case is served by the rule, not the default action.
    """
    vpc_id, subnet_ids = _vpc_and_subnets(ctx)
    sg_id = _open_http_sg(ctx, vpc_id, 80)
    lb = _create_active_alb(ctx, subnet_ids, sg_id)
    listener = _create_listener(ctx, lb["LoadBalancerArn"], _fixed("DEFAULT", "404"))
    _create_rule(ctx, listener["ListenerArn"], 10,
                 [{"Field": "http-header", "HttpHeaderConfig": {"HttpHeaderName": "X-Env", "Values": ["prod"]}}],
                 _fixed("BY-HEADER"))
    url = f"http://{lb['DNSName']}/"
    # Positive control: the exact value routes to the rule.
    _wait_for_body(ctx, url, (200, "BY-HEADER"), headers={"X-Env": "prod"})
    for value in ("PROD", "Prod"):
        status, _h, body = _http(ctx, url, headers={"X-Env": value})
        assert (status, body.strip()) == (200, "BY-HEADER"), (
            f"X-Env: {value} was served {(status, body.strip())!r}; the header condition 'prod' "
            f"must match it case-insensitively"
        )
    status, _h, body = _http(ctx, url, headers={"X-Env": "staging"})
    assert (status, body.strip()) == (404, "DEFAULT"), f"a non-matching value was served {(status, body.strip())!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
