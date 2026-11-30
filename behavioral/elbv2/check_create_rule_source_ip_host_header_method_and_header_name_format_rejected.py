"""create-rule-source-ip-host-header-method-and-header-name-format-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-rule-source-ip-host-header-method-and-header-name-format-rejected"
GROUP = "listener-rule-validation"
SERVICES = ["elbv2"]

_FIXED = {"Type": "fixed-response",
          "FixedResponseConfig": {"StatusCode": "200", "ContentType": "text/plain", "MessageBody": "ok"}}


def _error(fn):
    """The ``(code, message)`` ``fn`` is refused with. An unexpected success raises, naming it."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the rule to be refused, but it was created: {result!r}")


def _delete_lb_and_wait(elb, lb_arn: str, budget_s: float = 300.0) -> None:
    try:
        elb.delete_load_balancer(LoadBalancerArn=lb_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            elb.describe_load_balancers(LoadBalancerArns=[lb_arn])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return
            raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"the load balancer still resolves {budget_s}s after its delete")
        time.sleep(5)


def _rule_priorities(elb, listener_arn: str) -> set:
    priorities = set()
    for page in elb.get_paginator("describe_rules").paginate(ListenerArn=listener_arn):
        priorities.update(r["Priority"] for r in page["Rules"])
    return priorities


def _source_ip(values):
    return {"Field": "source-ip", "SourceIpConfig": {"Values": values}}


def _host_header(values):
    return {"Field": "host-header", "HostHeaderConfig": {"Values": values}}


def _method(values):
    return {"Field": "http-request-method", "HttpRequestMethodConfig": {"Values": values}}


def _header(name, values):
    return {"Field": "http-header", "HttpHeaderConfig": {"HttpHeaderName": name, "Values": values}}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateRule rejects a malformed source-ip, host-header, http-request-method or http-header
    condition value with its own exact message, while a documented neighbour of each is accepted
    and listed.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/rule-condition-types.html
    """
    elb = ctx.client("elbv2")
    net = ctx.network()
    subnets = net.subnet_ids[:2]
    assert len(subnets) == 2, f"the run's network has {len(net.subnet_ids)} subnet(s), an ALB needs two"

    lb_arn = elb.create_load_balancer(
        Name=ctx.unique_name("sim2real-behav-condlb-")[:32].rstrip("-"),
        Subnets=subnets, Scheme="internal", Type="application",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(lambda: _delete_lb_and_wait(elb, lb_arn))
    listener_arn = elb.create_listener(
        LoadBalancerArn=lb_arn, Protocol="HTTP", Port=80, DefaultActions=[_FIXED],
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(lambda: elb.delete_listener(ListenerArn=listener_arn))

    rejections = [
        (1, _source_ip(["10.0.0.1"]), "ValidationError",
         "The specified value '10.0.0.1' is not a valid CIDR block"),
        (2, _source_ip(["10.0.*.0/24"]), "ValidationError",
         "The specified value '10.0.*.0/24' is not a valid CIDR block"),
        (3, _source_ip(["not-an-ip"]), "ValidationError",
         "The specified value 'not-an-ip' is not a valid CIDR block"),
        (4, _host_header(["localhost"]), "ValidationError",
         "Condition value 'localhost' contains a character that is not valid"),
        (5, _method(["get"]), "ValidationError",
         "Condition value 'get' contains a character that is not valid"),
        (6, _method(["G*"]), "ValidationError",
         "Condition value 'G*' contains a character that is not valid"),
        (7, _header("A" * 41, ["a"]), "ValidationError",
         "Condition value for 'http-header' cannot contain more than 40 characters"),
        (8, _header("Host", ["a.example.com"]), "ValidationError",
         "You cannot specify 'host' as an HTTP header name"),
    ]
    for priority, condition, want_code, want_msg in rejections:
        code, msg = _error(lambda condition=condition, priority=priority: elb.create_rule(
            ListenerArn=listener_arn, Priority=priority, Conditions=[condition], Actions=[_FIXED],
        ))
        assert code == want_code, f"priority {priority}: expected {want_code}, got {code!r}"
        assert msg == want_msg, f"priority {priority}: expected message {want_msg!r}, got {msg!r}"

    # None of the rejected calls created a rule.
    assert _rule_priorities(elb, listener_arn) == {"default"}, (
        f"a rejected CreateRule still left a rule behind: {_rule_priorities(elb, listener_arn)!r}"
    )

    controls = [
        (20, _source_ip(["203.0.113.0/24"])),
        (21, _host_header(["example.123"])),
        (22, _method(["PURGE"])),
        (23, _header("X-*", ["a"])),
        (24, _header("X-Example-Flag", ["a"])),
    ]
    control_priorities = set()
    for priority, condition in controls:
        rule = elb.create_rule(
            ListenerArn=listener_arn, Priority=priority, Conditions=[condition], Actions=[_FIXED],
        )["Rules"][0]
        ctx.on_cleanup(lambda arn=rule["RuleArn"]: elb.delete_rule(RuleArn=arn))
        control_priorities.add(str(priority))

    # The accepted rules, and only those, are now listed by an independent read.
    assert _rule_priorities(elb, listener_arn) == control_priorities | {"default"}, (
        f"listed priorities {_rule_priorities(elb, listener_arn)!r} do not match the accepted "
        f"set {control_priorities | {'default'}!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
