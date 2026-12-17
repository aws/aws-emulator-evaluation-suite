"""practice-run-blocking-alarm-raised-mid-run-stops-shift."""
from __future__ import annotations

import ipaddress
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

_SHIFT_ID = re.compile(r"[A-Za-z0-9-]{6,36}")

CHECK = "practice-run-blocking-alarm-raised-mid-run-stops-shift"
GROUP = "practice-run-alarms"
SERVICES = ["arc-zonal-shift", "cloudwatch"]

_NAMESPACE = "Sim2Real/ArcPracticeRun"
_TAG = [{"Key": "sim2real", "Value": "arc-practice-blocking"}]


def _wait_for(read, done, budget_s, what):
    """Read, then back off from 2 s, until ``done(value)``; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    value = None
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f} s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _put_alarm(cw, name, missing):
    cw.put_metric_alarm(
        AlarmName=name,
        Namespace=_NAMESPACE,
        MetricName=name,
        Statistic="Maximum",
        Period=60,
        EvaluationPeriods=1,
        Threshold=1.0,
        ComparisonOperator="GreaterThanOrEqualToThreshold",
        TreatMissingData=missing,
        ActionsEnabled=False,
        Tags=_TAG,
    )


def _alarm_state(cw, name):
    return cw.describe_alarms(AlarmNames=[name])["MetricAlarms"][0]


def _managed_nlb(ctx, elbv2, arc):
    """An internal NLB in two zones, opted in to zonal shift; returns (arn, zone ids ARC weighs)."""
    net = ctx.network()
    zones = sorted(net.subnets)[:2]
    assert len(zones) == 2, f"the run's network spans {zones!r}; two zones are needed"
    name = ctx.unique_name("sim2real-xsvc-")
    tg_arn = elbv2.create_target_group(
        Name=name, Protocol="TCP", Port=80, VpcId=net.vpc_id, TargetType="ip", Tags=_TAG,
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(lambda: _drop_target_group(elbv2, tg_arn))
    lb_arn = elbv2.create_load_balancer(
        Name=name,
        Subnets=[net.subnets[z] for z in zones],
        Scheme="internal",
        Type="network",
        Tags=_TAG,
    )["LoadBalancers"][0]["LoadBalancerArn"]
    lb_shape = (rf"arn:aws[a-z-]*:elasticloadbalancing:{re.escape(ctx.region)}:{ctx.account}"
                rf":loadbalancer/net/{re.escape(name)}/[0-9a-f]+")
    assert re.fullmatch(lb_shape, lb_arn), "the load balancer ARN does not name a network load balancer"

    def _drop_lb(arn=lb_arn):
        try:
            elbv2.delete_load_balancer(LoadBalancerArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
                raise
            return
        _wait_for(lambda: _lb_exists(elbv2, name), lambda present: not present, 300.0,
                  "load balancer deletion")

    ctx.on_cleanup(_drop_lb)
    _wait_for(
        lambda: elbv2.describe_load_balancers(LoadBalancerArns=[lb_arn])["LoadBalancers"][0]["State"]["Code"],
        lambda code: code == "active",
        600.0,
        "load balancer state active",
    )
    # One target address in each zone's subnet gives the load balancer capacity in both zones.
    cidrs = {
        sub["SubnetId"]: sub["CidrBlock"]
        for sub in ctx.client("ec2").describe_subnets(SubnetIds=[net.subnets[z] for z in zones])["Subnets"]
    }
    elbv2.register_targets(
        TargetGroupArn=tg_arn,
        Targets=[{"Id": str(ipaddress.ip_network(cidrs[net.subnets[z]])[20])} for z in zones],
    )
    elbv2.create_listener(
        LoadBalancerArn=lb_arn, Protocol="TCP", Port=80,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg_arn}],
    )
    elbv2.modify_load_balancer_attributes(
        LoadBalancerArn=lb_arn,
        Attributes=[{"Key": "zonal_shift.config.enabled", "Value": "true"}],
    )
    resource = _wait_for(
        lambda: _managed(arc, lb_arn),
        # ARC can report one zone's weight before the other's; wait until it weighs both.
        lambda r: bool(r) and len(r.get("appliedWeights") or {}) == len(zones),
        900.0,
        "registration with an applied weight for both zones",
    )
    return lb_arn, sorted(resource["appliedWeights"])


def _drop_target_group(elbv2, tg_arn):
    """Delete the target group once the load balancer using it is gone."""
    pause = 2.0
    for attempt in range(10):
        try:
            elbv2.delete_target_group(TargetGroupArn=tg_arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "TargetGroupNotFound":
                return
            if code != "ResourceInUse" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _lb_exists(elbv2, name):
    try:
        elbv2.describe_load_balancers(Names=[name])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
            return False
        raise
    return True


def _managed(arc, lb_arn):
    """The managed resource, or None while ARC has not registered the load balancer yet."""
    try:
        return arc.get_managed_resource(resourceIdentifier=lb_arn)
    except ClientError as exc:
        # Until registration completes ARC answers that the resource is not managed.
        if exc.response["Error"]["Code"] in ("AccessDeniedException", "ResourceNotFoundException"):
            return None
        raise


def _find_shift(arc, lb_arn, shift_id):
    for status in ("ACTIVE", "CANCELED", "EXPIRED"):
        token = None
        while True:
            kwargs = {"resourceIdentifier": lb_arn, "status": status}
            if token:
                kwargs["nextToken"] = token
            page = arc.list_zonal_shifts(**kwargs)
            for item in page["items"]:
                if item["zonalShiftId"] == shift_id:
                    return item
            token = page.get("nextToken")
            if not token:
                break
    return None


def _end_practice_run(arc, lb_arn, shift_id):
    """Cancel the run if it is still active; a refusal counts as done only once a read agrees."""
    seen = _find_shift(arc, lb_arn, shift_id)
    if seen is None or seen["status"] != "ACTIVE":
        return
    try:
        arc.cancel_practice_run(zonalShiftId=shift_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        again = _find_shift(arc, lb_arn, shift_id)
        if again is not None and again["status"] != "ACTIVE":
            return
        raise


def _drop_configuration(arc, lb_arn):
    """Delete the practice run configuration; a run still ending answers ConflictException."""
    pause = 2.0
    for attempt in range(10):
        try:
            arc.delete_practice_run_configuration(resourceIdentifier=lb_arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


@tags("axis:happy-path", "cap:c4", "concern:metrics", "plane:control")
def run(ctx) -> None:
    """A blocking alarm entering ALARM stops a practice run already in progress: the shift ends,
    the zone's applied weight returns to 1.0, and the outcome alarm that stayed OK is not blamed.

    Reference: https://docs.aws.amazon.com/r53recovery/latest/dg/arc-zonal-autoshift.how-it-works.alarms.html
    """
    arc = ctx.client("arc-zonal-shift")
    cw = ctx.client("cloudwatch")
    elbv2 = ctx.client("elbv2")

    outcome = ctx.unique_name("sim2real-xsvc-outcome-")
    blocking = ctx.unique_name("sim2real-xsvc-blocking-")
    for name in (outcome, blocking):
        _put_alarm(cw, name, "notBreaching")
        ctx.on_cleanup(lambda n=name: cw.delete_alarms(AlarmNames=[n]))
        # With no data and a not-breaching policy the next evaluation keeps the alarm OK.
        cw.set_alarm_state(AlarmName=name, StateValue="OK", StateReason="no data yet")

    lb_arn, zones = _managed_nlb(ctx, elbv2, arc)
    away = zones[0]
    arns = {}
    for name in (outcome, blocking):
        arns[name] = _wait_for(lambda n=name: _alarm_state(cw, n), lambda a: a["StateValue"] == "OK",
                               300.0, f"alarm {name} state OK")["AlarmArn"]
        alarm_shape = rf"arn:aws[a-z-]*:cloudwatch:{re.escape(ctx.region)}:{ctx.account}:alarm:{re.escape(name)}"
        assert re.fullmatch(alarm_shape, arns[name]), f"the ARN of alarm {name} is not a CloudWatch alarm ARN"
    arc.create_practice_run_configuration(
        resourceIdentifier=lb_arn,
        outcomeAlarms=[{"type": "CLOUDWATCH", "alarmIdentifier": arns[outcome]}],
        blockingAlarms=[{"type": "CLOUDWATCH", "alarmIdentifier": arns[blocking]}],
    )
    ctx.on_cleanup(lambda: _drop_configuration(arc, lb_arn))

    started = arc.start_practice_run(resourceIdentifier=lb_arn, awayFrom=away, comment="blocking")
    shift_id = started["zonalShiftId"]
    ctx.on_cleanup(lambda sid=shift_id: _end_practice_run(arc, lb_arn, sid))
    assert _SHIFT_ID.fullmatch(shift_id), (
        f"zonalShiftId has length {len(shift_id)} and does not match [A-Za-z0-9-]{{6,36}}"
    )
    _wait_for(
        lambda: arc.get_managed_resource(resourceIdentifier=lb_arn)["appliedWeights"],
        lambda w: w.get(away) == 0.0,
        300.0,
        f"applied weight 0.0 for {away}",
    )

    before = _find_shift(arc, lb_arn, shift_id)
    before_state = (before["status"], before.get("practiceRunOutcome")) if before else None
    assert before_state == ("ACTIVE", "PENDING"), (
        f"before the blocking alarm is raised the practice run reads {before_state!r}, "
        "expected ('ACTIVE', 'PENDING')"
    )

    # A breaching missing-data policy keeps the alarm in ALARM after the forced state change.
    _put_alarm(cw, blocking, "breaching")
    cw.set_alarm_state(AlarmName=blocking, StateValue="ALARM", StateReason="blocking alarm raised")
    _wait_for(lambda: _alarm_state(cw, blocking)["StateValue"], lambda s: s == "ALARM", 180.0,
              "blocking alarm state ALARM")

    ended = _wait_for(
        lambda: _find_shift(arc, lb_arn, shift_id),
        lambda s: s is not None and s["status"] != "ACTIVE" and s.get("practiceRunOutcome") != "PENDING",
        600.0,
        "the practice run stopping after its blocking alarm was raised",
    )
    assert ended["status"] == "EXPIRED", f"the stopped practice run reads {ended!r}"
    assert ended["practiceRunOutcome"] == "INTERRUPTED", (
        f"the stopped practice run reads {ended!r}, expected outcome INTERRUPTED"
    )
    outcome_now = _alarm_state(cw, outcome)["StateValue"]
    assert outcome_now == "OK", f"the outcome alarm is {outcome_now!r}; it was never raised"
    _wait_for(
        lambda: arc.get_managed_resource(resourceIdentifier=lb_arn)["appliedWeights"],
        lambda w: w.get(away) == 1.0,
        300.0,
        f"applied weight 1.0 restored for {away}",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
