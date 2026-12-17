"""create-practice-run-configuration-absent-alarm-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-practice-run-configuration-absent-alarm-rejected"
GROUP = "practice-run-alarms"
SERVICES = ["arc-zonal-shift", "cloudwatch"]

_NAMESPACE = "Sim2Real/ArcPracticeRun"
_TAG = [{"Key": "sim2real", "Value": "arc-practice-absent"}]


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
    lb_arn = elbv2.create_load_balancer(
        Name=name,
        Subnets=[net.subnets[z] for z in zones],
        Scheme="internal",
        Type="network",
        Tags=_TAG,
    )["LoadBalancers"][0]["LoadBalancerArn"]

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
    elbv2.modify_load_balancer_attributes(
        LoadBalancerArn=lb_arn,
        Attributes=[{"Key": "zonal_shift.config.enabled", "Value": "true"}],
    )
    resource = _wait_for(
        lambda: _managed(arc, lb_arn),
        lambda r: bool(r and r.get("appliedWeights")),
        900.0,
        "registration as a zonal shift managed resource",
    )
    return lb_arn, sorted(resource["appliedWeights"])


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


def _refusal(call):
    """The (code, message) a refused call answers; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreatePracticeRunConfiguration refuses an outcome alarm ARN naming no CloudWatch alarm and
    stores nothing; the same request naming an alarm that exists is accepted and read back.

    Reference: https://docs.aws.amazon.com/r53recovery/latest/dg/arc-zonal-autoshift.how-it-works.alarms.html
    """
    arc = ctx.client("arc-zonal-shift")
    cw = ctx.client("cloudwatch")
    elbv2 = ctx.client("elbv2")

    alarm = ctx.unique_name("sim2real-xsvc-present-")
    _put_alarm(cw, alarm, "notBreaching")
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[alarm]))
    lb_arn, _ = _managed_nlb(ctx, elbv2, arc)
    present_arn = _alarm_state(cw, alarm)["AlarmArn"]
    absent_name = ctx.unique_name("sim2real-xsvc-absent-")
    absent_arn = present_arn.rsplit(":", 1)[0] + ":" + absent_name
    absent_found = cw.describe_alarms(AlarmNames=[absent_name])["MetricAlarms"]
    assert absent_found == [], f"an alarm named {absent_name!r} exists: {absent_found!r}"

    ctx.on_cleanup(lambda: _drop_configuration(arc, lb_arn))
    got = _refusal(
        lambda: arc.create_practice_run_configuration(
            resourceIdentifier=lb_arn,
            outcomeAlarms=[{"type": "CLOUDWATCH", "alarmIdentifier": absent_arn}],
        )
    )
    assert got == ("ValidationException", (
        "Invalid alarm condition: 'Provide a valid Amazon Cloudwatch alarm ARN or other valid "
        "supported alarm'"
    )), (
        f"an outcome alarm that does not exist was refused with {got!r}"
    )
    after_refusal = arc.get_managed_resource(resourceIdentifier=lb_arn)
    assert "practiceRunConfiguration" not in after_refusal, (
        f"the refused request stored {after_refusal.get('practiceRunConfiguration')!r}"
    )

    created = arc.create_practice_run_configuration(
        resourceIdentifier=lb_arn,
        outcomeAlarms=[{"type": "CLOUDWATCH", "alarmIdentifier": present_arn}],
    )
    assert created["arn"] == lb_arn, f"the configuration names resource {created['arn']!r}"
    stored = arc.get_managed_resource(resourceIdentifier=lb_arn).get("practiceRunConfiguration")
    assert stored is not None, "the accepted configuration is missing from GetManagedResource"
    assert stored["outcomeAlarms"] == [{"type": "CLOUDWATCH", "alarmIdentifier": present_arn}], (
        f"the stored outcome alarms are {stored['outcomeAlarms']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
