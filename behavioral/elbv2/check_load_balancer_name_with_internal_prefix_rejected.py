"""load-balancer-name-with-internal-prefix-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "load-balancer-name-with-internal-prefix-rejected"
GROUP = "load-balancer-names"
SERVICES = ["elbv2"]

_TAGS = [{"Key": "sim2real", "Value": "internal-prefix-name"}]
# The quoted load balancer name a refusal echoes, masked so the message is graded by template.
_QUOTED_NAME = re.compile(r"(?<=^The load balancer name ')[^']+(?=')")
_PREFIX_REFUSAL = ("ValidationError", "The load balancer name '<name>' cannot begin with 'internal-'")


def _deadline(ctx, cap: float, floor: float = 30.0) -> float:
    left = ctx.time_left()
    span = cap if left is None else max(floor, min(cap, left - 30.0))
    return time.monotonic() + span


def _delete_and_wait(ctx, elb, arn: str) -> None:
    """Delete the load balancer and poll until it reads not found."""
    try:
        elb.delete_load_balancer(LoadBalancerArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
            raise
    deadline = _deadline(ctx, 300.0)
    while True:
        try:
            elb.describe_load_balancers(LoadBalancerArns=[arn])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("load balancer still listed after its delete")
        time.sleep(2)


def _create(ctx, elb, name: str, subnets: list, sg: str) -> dict:
    """Create an internal ALB; a create that is accepted registers its delete before returning."""
    lb = elb.create_load_balancer(
        Name=name, Subnets=subnets, SecurityGroups=[sg], Scheme="internal",
        Type="application", Tags=_TAGS,
    )["LoadBalancers"][0]
    ctx.on_cleanup(lambda a=lb["LoadBalancerArn"]: _delete_and_wait(ctx, elb, a), holds_earlier=True)
    return lb


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the create to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateLoadBalancer refuses a name beginning with internal-, the prefix AWS reserves for
    internal DNS names; nothing is created, and the same name without the prefix is accepted.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_CreateLoadBalancer.html
    """
    elb = ctx.client("elbv2")
    net = ctx.network()
    subnets = net.subnet_ids[:2]
    assert len(subnets) == 2, f"the network offers {len(subnets)} subnet(s), need two zones"
    sg = net.security_group_id

    stem = ctx.unique_name("sim2real-")  # 21 chars, so the prefixed name stays within 32
    bad = f"internal-{stem}"
    got = _refused(lambda: _create(ctx, elb, bad, subnets, sg))
    masked = (got[0], _QUOTED_NAME.sub("<name>", got[1]))
    assert masked == _PREFIX_REFUSAL, f"a name beginning with internal- was refused with {got!r}"

    # The reserved prefix is refused on lookup too, and no listed load balancer carries the name.
    lookup = _refused(lambda: elb.describe_load_balancers(Names=[bad]))
    masked = (lookup[0], _QUOTED_NAME.sub("<name>", lookup[1]))
    assert masked == _PREFIX_REFUSAL, f"looking up the refused name answered {lookup!r}"
    pages = elb.get_paginator("describe_load_balancers").paginate()
    listed = [lb["LoadBalancerName"] for page in pages for lb in page["LoadBalancers"]]
    assert bad not in listed and stem not in listed, (
        f"a load balancer exists under the refused name or its stem before the control: "
        f"{[n for n in listed if n in (bad, stem)]!r}"
    )

    # Positive control: the same name without the reserved prefix is accepted.
    lb = _create(ctx, elb, stem, subnets, sg)
    assert lb["LoadBalancerName"] == stem, f"created name read {lb['LoadBalancerName']!r}"
    assert re.fullmatch(
        rf"arn:aws[\w-]*:elasticloadbalancing:{ctx.region}:\d{{12}}:loadbalancer/app/{stem}/[0-9a-f]{{16}}",
        lb["LoadBalancerArn"],
    ), f"accepted load balancer ARN has an unexpected shape: {lb['LoadBalancerArn']!r}"
    found = elb.describe_load_balancers(Names=[stem])["LoadBalancers"]
    assert [x["LoadBalancerArn"] for x in found] == [lb["LoadBalancerArn"]], (
        f"looking up the accepted name found {len(found)} load balancer(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
