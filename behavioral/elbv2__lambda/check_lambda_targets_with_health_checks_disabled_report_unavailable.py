"""lambda-targets-with-health-checks-disabled-report-unavailable."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-targets-with-health-checks-disabled-report-unavailable"
GROUP = "target-health"
SERVICES = ["elbv2", "lambda"]

_HANDLER = (
    "def handler(event, context):\n"
    "    return {'statusCode': 200, 'headers': {'Content-Type': 'text/plain'}, 'body': 'ok'}\n"
)
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_DISABLED = {
    "State": "unavailable",
    "Reason": "Target.HealthCheckDisabled",
    "Description": "Health checks are not enabled for this target",
}
_TAGS = [{"Key": "sim2real", "Value": "lambda-health-disabled"}]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap: float, floor: float = 30.0) -> float:
    left = ctx.time_left()
    span = cap if left is None else max(floor, min(cap, left - 30.0))
    return time.monotonic() + span


def _reap_log_group(ctx, logs, name: str) -> None:
    """Delete the function's log group until three reads in a row find it absent."""
    deadline = _deadline(ctx, 120.0)
    absent = 0
    while absent < 3:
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
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept reappearing")
            time.sleep(2)


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _create_function(ctx, lam, name: str, role_arn: str) -> str:
    """Create the function, retrying while the new role is not yet assumable."""
    delay = 2.0
    for attempt in range(10):
        try:
            out = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": _zip()}, Timeout=5,
                Tags={"sim2real": "lambda-health-disabled"},
            )
            return out["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(delay)  # IAM propagation of the new role
            delay = min(delay * 1.6, 10.0)
    raise AssertionError("unreachable")


def _wait_active(ctx, lam, name: str) -> None:
    deadline = _deadline(ctx, 120.0)
    while True:
        state = lam.get_function_configuration(FunctionName=name)["State"]
        if state == "Active":
            return
        assert state == "Pending", f"function reached state {state!r}, expected Active"
        assert time.monotonic() < deadline, "function did not become Active"
        time.sleep(2)


def _delete_lb(ctx, elb, arn: str) -> None:
    """Delete the load balancer and wait until it reads not found."""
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


def _delete_tg(elb, arn: str) -> None:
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
            time.sleep(delay)  # the deleted load balancer still releases its listeners
            delay = min(delay * 2, 20.0)


def _register(elb, tg_arn: str, fn_arn: str) -> None:
    """Register the function, retrying while its new invoke grant propagates."""
    delay = 2.0
    for attempt in range(10):
        try:
            elb.register_targets(TargetGroupArn=tg_arn, Targets=[{"Id": fn_arn}])
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(delay)  # the resource-policy statement propagating
            delay = min(delay * 1.6, 10.0)


def _health(elb, tg_arn: str) -> list:
    return elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]


def _poll_state(ctx, elb, tg_arn: str, want: str) -> list:
    deadline = _deadline(ctx, 300.0)
    seen = []
    while True:
        descs = _health(elb, tg_arn)
        if descs:
            seen.append(descs[0]["TargetHealth"])
            if descs[0]["TargetHealth"].get("State") == want:
                return descs
        if time.monotonic() > deadline:
            raise AssertionError(f"target never reached {want!r}; last reads {seen[-3:]!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Lambda target in a target group with health checks disabled reports exactly
    unavailable / Target.HealthCheckDisabled once a listener forwards to it, by default action or rule.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/lambda-functions.html
    """
    elb = ctx.client("elbv2")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    net = ctx.network()
    subnets = net.subnet_ids[:2]
    assert len(subnets) == 2, f"the network offers {len(subnets)} subnet(s), need two zones"

    role = ctx.unique_name("sim2real-lhd-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST), Tags=_TAGS
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-lhd-")
    ctx.on_cleanup(lambda: _reap_log_group(ctx, logs, f"/aws/lambda/{fn}"))
    fn_arn = _create_function(ctx, lam, fn, role_arn)
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException")
    )
    assert re.fullmatch(rf"arn:aws[\w-]*:lambda:{ctx.region}:\d{{12}}:function:{fn}", fn_arn), (
        f"function ARN has an unexpected shape: {fn_arn!r}"
    )
    _wait_active(ctx, lam, fn)

    groups = {}
    for role_name in ("default", "rule"):
        tg_name = ctx.unique_name("sim2real-lhd-")
        tg = elb.create_target_group(
            Name=tg_name, TargetType="lambda", HealthCheckEnabled=False, Tags=_TAGS
        )["TargetGroups"][0]
        tg_arn = tg["TargetGroupArn"]
        ctx.on_cleanup(lambda a=tg_arn: _delete_tg(elb, a))
        assert re.fullmatch(
            rf"arn:aws[\w-]*:elasticloadbalancing:{ctx.region}:\d{{12}}:targetgroup/{tg_name}/[0-9a-f]{{16}}",
            tg_arn,
        ), f"target group ARN has an unexpected shape: {tg_arn!r}"
        assert tg["HealthCheckEnabled"] is False, f"HealthCheckEnabled read {tg['HealthCheckEnabled']!r}"
        lam.add_permission(
            FunctionName=fn, StatementId=f"elb-{role_name}", Action="lambda:InvokeFunction",
            Principal="elasticloadbalancing.amazonaws.com", SourceArn=tg_arn,
        )
        _register(elb, tg_arn, fn_arn)
        groups[role_name] = tg_arn

    # Before any listener forwards to the group, the target is registered but not in use.
    before = _poll_state(ctx, elb, groups["default"], "unused")
    assert before[0]["TargetHealth"] == {
        "State": "unused",
        "Reason": "Target.NotInUse",
        "Description": "Target group is not configured to receive traffic from the load balancer",
    }, f"target health before any listener read {before[0]['TargetHealth']!r}"

    lb_name = ctx.unique_name("sim2real-lhd-")
    lb = elb.create_load_balancer(
        Name=lb_name, Subnets=subnets, SecurityGroups=[net.security_group_id],
        Scheme="internal", Type="application", Tags=_TAGS,
    )["LoadBalancers"][0]
    lb_arn = lb["LoadBalancerArn"]
    ctx.on_cleanup(lambda: _delete_lb(ctx, elb, lb_arn), holds_earlier=True)
    assert re.fullmatch(
        rf"arn:aws[\w-]*:elasticloadbalancing:{ctx.region}:\d{{12}}:loadbalancer/app/{lb_name}/[0-9a-f]{{16}}",
        lb_arn,
    ), f"load balancer ARN has an unexpected shape: {lb_arn!r}"

    listener_arn = elb.create_listener(
        LoadBalancerArn=lb_arn, Protocol="HTTP", Port=80,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": groups["default"]}],
    )["Listeners"][0]["ListenerArn"]
    assert re.fullmatch(
        rf"arn:aws[\w-]*:elasticloadbalancing:{ctx.region}:\d{{12}}:listener/app/{lb_name}/[0-9a-f]{{16}}/[0-9a-f]{{16}}",
        listener_arn,
    ), f"listener ARN has an unexpected shape: {listener_arn!r}"
    rule_arn = elb.create_rule(
        ListenerArn=listener_arn, Priority=10,
        Conditions=[{"Field": "path-pattern", "PathPatternConfig": {"Values": ["/by-rule/*"]}}],
        Actions=[{"Type": "forward", "TargetGroupArn": groups["rule"]}],
    )["Rules"][0]["RuleArn"]
    assert re.fullmatch(
        rf"arn:aws[\w-]*:elasticloadbalancing:{ctx.region}:\d{{12}}:listener-rule/app/{lb_name}/[0-9a-f]{{16}}/[0-9a-f]{{16}}/[0-9a-f]{{16}}",
        rule_arn,
    ), f"rule ARN has an unexpected shape: {rule_arn!r}"

    for role_name, tg_arn in groups.items():
        descs = _poll_state(ctx, elb, tg_arn, "unavailable")
        assert len(descs) == 1, f"{role_name} group lists {len(descs)} targets, expected 1"
        assert descs[0]["Target"]["Id"] == fn_arn, (
            f"{role_name} group lists target {descs[0]['Target'].get('Id')!r}, not the function"
        )
        assert descs[0]["TargetHealth"] == _DISABLED, (
            f"{role_name} group target health read {descs[0]['TargetHealth']!r}, expected {_DISABLED!r}"
        )
        # The state holds: further reads of a health-check-disabled target return the same answer.
        for _ in range(2):
            again = _health(elb, tg_arn)
            assert [d["TargetHealth"] for d in again] == [_DISABLED], (
                f"{role_name} group target health changed on a later read: {again!r}"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
