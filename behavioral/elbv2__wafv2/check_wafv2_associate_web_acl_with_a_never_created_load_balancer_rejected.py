"""wafv2-associate-web-acl-with-a-never-created-load-balancer-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "wafv2-associate-web-acl-with-a-never-created-load-balancer-rejected"
GROUP = "cross-service"
SERVICES = ['elbv2', 'wafv2']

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


# ===== end helpers =====


def _error(fn):
    """The ``(code, message)`` ``fn`` raises. An unexpected success raises too, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Associating a regional web ACL with a load balancer ARN that names no load balancer is
    refused with WAFNonexistentItemException, and the web ACL lists no protected resource after it,
    while the same web ACL associates with a real load balancer.
    """
    waf = ctx.client("wafv2")
    elb = ctx.client("elbv2")
    vpc_id, subnet_ids = _vpc_and_subnets(ctx)
    vis = {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False, "MetricName": "sim2realbehav"}
    acl = waf.create_web_acl(Name=ctx.unique_name("sim2real-behav-acl-"), Scope="REGIONAL",
                             DefaultAction={"Allow": {}}, VisibilityConfig=vis, Tags=list(_TAGS))["Summary"]

    def _drop_acl():
        lock = waf.get_web_acl(Name=acl["Name"], Scope="REGIONAL", Id=acl["Id"])["LockToken"]
        _delete_retrying(lambda: waf.delete_web_acl(Name=acl["Name"], Scope="REGIONAL", Id=acl["Id"], LockToken=lock),
                         gone={"WAFNonexistentItemException"}, busy={"WAFAssociatedItemException"}, timeout_s=120)

    ctx.on_cleanup(_drop_acl)
    lb = _retry_throttled(lambda: elb.create_load_balancer(
        Name=ctx.unique_name("sim2real-behav-lb-")[:32].rstrip("-"), Subnets=subnet_ids,
        Scheme="internal", Type="application", Tags=list(_TAGS)))["LoadBalancers"][0]
    lb_arn = lb["LoadBalancerArn"]
    ctx.on_cleanup(lambda: _delete_retrying(lambda: elb.delete_load_balancer(LoadBalancerArn=lb_arn),
                                            gone={"LoadBalancerNotFound"}))
    _poll_until(lambda: elb.describe_load_balancers(LoadBalancerArns=[lb_arn])["LoadBalancers"][0]["State"]["Code"],
                lambda s: s in ("active", "failed"), timeout_s=600, interval_s=10, description="load balancer active")

    # Positive control: the real load balancer associates.
    _retry_throttled(lambda: waf.associate_web_acl(WebACLArn=acl["ARN"], ResourceArn=lb_arn))
    ctx.on_cleanup(lambda: _delete_retrying(lambda: waf.disassociate_web_acl(ResourceArn=lb_arn),
                                            gone={"WAFNonexistentItemException"}))
    assert waf.get_web_acl_for_resource(ResourceArn=lb_arn)["WebACL"]["ARN"] == acl["ARN"]

    # The never-created load balancer: same account, region and ARN shape, unused name and id.
    ghost = lb_arn.rsplit("/", 2)[0] + "/" + ctx.unique_name("ghost-")[:32].rstrip("-") + "/0123456789abcdef"
    # An association the call should never have made would hold the web ACL; drop it first.
    ctx.on_cleanup(lambda: _delete_retrying(lambda: waf.disassociate_web_acl(ResourceArn=ghost),
                                            gone={"WAFNonexistentItemException", "WAFInvalidParameterException"}))
    code, message = _error(lambda: waf.associate_web_acl(WebACLArn=acl["ARN"], ResourceArn=ghost))
    assert code == "WAFNonexistentItemException", f"associating a never-created load balancer gave {code!r}"
    assert message == "AWS WAF couldn’t perform the operation because your resource doesn’t exist.", (
        f"MESSAGE={message!r}"
    )
    listed = waf.list_resources_for_web_acl(WebACLArn=acl["ARN"], ResourceType="APPLICATION_LOAD_BALANCER")["ResourceArns"]
    assert listed == [lb_arn], f"the web ACL lists {listed!r}, expected only the real load balancer"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
