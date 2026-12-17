"""default-listener-rules-describe-tags-return-empty-lists."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "default-listener-rules-describe-tags-return-empty-lists"
GROUP = "rule-tags"
SERVICES = ["elbv2"]

_LB_TAG = {"Key": "sim2real", "Value": "default-rule-tags"}


def _deadline(ctx, cap: float, floor: float = 30.0) -> float:
    left = ctx.time_left()
    span = cap if left is None else max(floor, min(cap, left - 30.0))
    return time.monotonic() + span


def _drop_lb(ctx, elb, arn: str) -> None:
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


def _drop_tg(elb, arn: str) -> None:
    delay = 2.0
    for attempt in range(8):
        try:
            elb.delete_target_group(TargetGroupArn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "TargetGroupNotFound":
                return
            if code != "ResourceInUse" or attempt == 7:
                raise
            time.sleep(delay)  # the deleted load balancer still releases its listener
            delay = min(delay * 2, 20.0)


def _arn_part(ctx, kind: str) -> str:
    return rf"arn:aws[\w-]*:elasticloadbalancing:{ctx.region}:\d{{12}}:{kind}"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The default rule of an NLB TCP listener and of an ALB HTTP listener is a taggable resource:
    DescribeTags on its ARN answers one entry with an empty Tags list, not the load balancer's tags.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-tags.html
    """
    elb = ctx.client("elbv2")
    net = ctx.network()
    subnets = net.subnet_ids[:2]
    assert len(subnets) == 2, f"the network offers {len(subnets)} subnet(s), need two zones"

    tg_name = ctx.unique_name("sim2real-drt-")
    tg_arn = elb.create_target_group(
        Name=tg_name, Protocol="TCP", Port=80, VpcId=net.vpc_id, TargetType="instance",
        Tags=[_LB_TAG],
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(lambda: _drop_tg(elb, tg_arn))
    assert re.fullmatch(_arn_part(ctx, f"targetgroup/{tg_name}/[0-9a-f]{{16}}"), tg_arn), (
        f"target group ARN has an unexpected shape: {tg_arn!r}"
    )

    cases = (
        ("net", "network", "TCP", [{"Type": "forward", "TargetGroupArn": tg_arn}], {}),
        (
            "app", "application", "HTTP",
            [{"Type": "fixed-response", "FixedResponseConfig": {"StatusCode": "404"}}],
            {"SecurityGroups": [net.security_group_id]},
        ),
    )
    for kind, lb_type, protocol, actions, extra in cases:
        name = ctx.unique_name("sim2real-drt-")
        lb_arn = elb.create_load_balancer(
            Name=name, Subnets=subnets, Scheme="internal", Type=lb_type, Tags=[_LB_TAG], **extra
        )["LoadBalancers"][0]["LoadBalancerArn"]
        ctx.on_cleanup(lambda a=lb_arn: _drop_lb(ctx, elb, a), holds_earlier=True)
        assert re.fullmatch(_arn_part(ctx, f"loadbalancer/{kind}/{name}/[0-9a-f]{{16}}"), lb_arn), (
            f"{lb_type} load balancer ARN has an unexpected shape: {lb_arn!r}"
        )

        listener_arn = elb.create_listener(
            LoadBalancerArn=lb_arn, Protocol=protocol, Port=80, DefaultActions=actions
        )["Listeners"][0]["ListenerArn"]
        assert re.fullmatch(
            _arn_part(ctx, f"listener/{kind}/{name}/[0-9a-f]{{16}}/[0-9a-f]{{16}}"), listener_arn
        ), f"{protocol} listener ARN has an unexpected shape: {listener_arn!r}"

        rules = elb.describe_rules(ListenerArn=listener_arn)["Rules"]
        assert len(rules) == 1, f"a new {protocol} listener has {len(rules)} rules, expected 1"
        rule = rules[0]
        assert (rule["IsDefault"], rule["Priority"]) == (True, "default"), (
            f"the {protocol} listener's only rule reads IsDefault/Priority "
            f"{(rule.get('IsDefault'), rule.get('Priority'))!r}"
        )
        rule_arn = rule["RuleArn"]
        assert re.fullmatch(
            _arn_part(ctx, f"listener-rule/{kind}/{name}/{listener_arn.rsplit('/', 2)[-2]}/"
                           f"{listener_arn.rsplit('/', 1)[-1]}/[0-9a-f]{{16}}"),
            rule_arn,
        ), f"default rule ARN is not listener-rule/{kind}/... under its listener: {rule_arn!r}"

        described = elb.describe_tags(ResourceArns=[rule_arn])["TagDescriptions"]
        assert described == [{"ResourceArn": rule_arn, "Tags": []}], (
            f"DescribeTags on the {protocol} default rule answered {described!r}"
        )

        # The load balancer's own tag is kept on the load balancer, not passed to its default rule.
        lb_tags = elb.describe_tags(ResourceArns=[lb_arn])["TagDescriptions"]
        assert lb_tags == [{"ResourceArn": lb_arn, "Tags": [_LB_TAG]}], (
            f"DescribeTags on the {lb_type} load balancer answered {lb_tags!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
