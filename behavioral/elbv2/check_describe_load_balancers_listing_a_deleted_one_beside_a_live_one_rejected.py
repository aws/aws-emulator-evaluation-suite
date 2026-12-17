"""describe-load-balancers-listing-a-deleted-one-beside-a-live-one-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-load-balancers-listing-a-deleted-one-beside-a-live-one-rejected"
GROUP = "validation"
SERVICES = ["elbv2"]

_THROTTLES = {"Throttling", "ThrottlingException", "RequestLimitExceeded"}


def _call(fn):
    """Run ``fn``, retrying only a throttle, a bounded number of times."""
    for attempt in range(6):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _THROTTLES or attempt == 5:
                raise
            time.sleep(1.5 * 2 ** attempt)


def _refusal(fn):
    """The (code, message) AWS refuses ``fn`` with; a success raises, naming what came back."""
    try:
        out = _call(fn)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {out!r}")


def _remove_lb(elb, arn):
    """Delete a load balancer and return once DescribeLoadBalancers no longer finds it."""
    try:
        _call(lambda: elb.delete_load_balancer(LoadBalancerArn=arn))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
            raise
    deadline = time.monotonic() + 300
    while True:
        try:
            _call(lambda: elb.describe_load_balancers(LoadBalancerArns=[arn]))
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("load balancer still described 300s after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once one of two load balancers is deleted, a DescribeLoadBalancers naming both, by ARN or by
    name, is refused whole as not found rather than answering the live one alone.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_DescribeLoadBalancers.html
    """
    elb = ctx.client("elbv2")
    subnets = list(ctx.network().subnet_ids)[:2]
    label = [{"Key": "sim2real", "Value": CHECK}]

    made = {}
    for role in ("kept", "gone"):
        name = ctx.unique_name(f"sim2real-{role}-")[:32].rstrip("-")
        lb = _call(lambda n=name: elb.create_load_balancer(
            Name=n, Type="network", Scheme="internal", Subnets=subnets, Tags=label))[
            "LoadBalancers"][0]
        ctx.on_cleanup(lambda a=lb["LoadBalancerArn"]: _remove_lb(elb, a), holds_earlier=True)
        made[role] = (name, lb["LoadBalancerArn"])
    (kept_name, kept_arn), (gone_name, gone_arn) = made["kept"], made["gone"]

    both = _call(lambda: elb.describe_load_balancers(LoadBalancerArns=[kept_arn, gone_arn]))
    assert {lb["LoadBalancerArn"] for lb in both["LoadBalancers"]} == {kept_arn, gone_arn}, (
        f"while both exist a two-ARN lookup returned {len(both['LoadBalancers'])} balancer(s)")

    _remove_lb(elb, gone_arn)

    by_arns = _refusal(lambda: elb.describe_load_balancers(LoadBalancerArns=[kept_arn, gone_arn]))
    assert by_arns == ("LoadBalancerNotFound", "One or more load balancers not found"), (
        f"a two-ARN lookup with one deleted answered {by_arns!r}")

    code, text = _refusal(lambda: elb.describe_load_balancers(Names=[kept_name, gone_name]))
    assert code == "LoadBalancerNotFound", f"a two-name lookup with one deleted answered {code!r}"
    assert text.startswith("Load balancers '[") and text.endswith("]' not found"), (
        f"a two-name lookup with one deleted was refused with {text!r}")
    assert gone_name in text and kept_name not in text, (
        "the two-name refusal should name the deleted balancer alone, not the live one")

    code, text = _refusal(lambda: elb.describe_load_balancer_attributes(LoadBalancerArn=gone_arn))
    assert code == "LoadBalancerNotFound", f"the deleted balancer's attributes answered {code!r}"
    assert text.startswith("Load balancer '") and text.endswith("' not found"), (
        f"reading the deleted balancer's attributes was refused with {text!r}")
    assert gone_arn in text, "the attributes refusal should name the deleted balancer's ARN"

    alone = _call(lambda: elb.describe_load_balancers(Names=[kept_name]))["LoadBalancers"]
    assert [lb["LoadBalancerArn"] for lb in alone] == [kept_arn], (
        f"the live balancer alone resolved to {len(alone)} balancer(s)")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
