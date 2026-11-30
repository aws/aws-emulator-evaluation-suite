"""cancel-practice-run-already-canceled-rejected."""
from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "cancel-practice-run-already-canceled-rejected"
GROUP = "state"
SERVICES = ["arc-zonal-shift"]

_REGISTER_WAIT_S = 900.0
_ALARM_WAIT_S = 240.0


def _refusal(call):
    """(code, message, reason) of the ClientError call raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message"), exc.response.get("reason")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _wait_for(read, done, budget_s, pause_s, what):
    """Read until done(value) holds; raise naming what never happened."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause_s)
        value = read()
    return value


def _undo(call, gone=(), busy=(), budget_s=600.0):
    """Run a teardown call; gone codes mean already deleted, busy codes are retried with backoff."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    for _ in range(10):
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone:
                return
            if code not in busy or time.monotonic() >= deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)
    call()


def _registered_nlb(ctx):
    """An internal NLB in two zones of the run network, opted in to zonal shift and registered."""
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    arc = ctx.client("arc-zonal-shift")
    net = ctx.network()
    subnets = ec2.describe_subnets(SubnetIds=list(net.subnet_ids))["Subnets"]
    one_per_zone = {}
    for subnet in sorted(subnets, key=lambda s: s["AvailabilityZoneId"]):
        one_per_zone.setdefault(subnet["AvailabilityZoneId"], subnet["SubnetId"])
    zones = sorted(one_per_zone)[:2]
    assert len(zones) == 2, f"the run network spans zones {sorted(one_per_zone)!r}; two are needed"

    lb = elbv2.create_load_balancer(
        Name=ctx.unique_name("sim2real-zsc")[:32].rstrip("-"),
        Type="network",
        Scheme="internal",
        Subnets=[one_per_zone[z] for z in zones],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["LoadBalancers"][0]
    lb_arn = lb["LoadBalancerArn"]

    def _drop_lb():
        _undo(lambda: elbv2.delete_load_balancer(LoadBalancerArn=lb_arn),
              gone=("LoadBalancerNotFound",), busy=("ResourceInUse",))
        elbv2.get_waiter("load_balancers_deleted").wait(
            LoadBalancerArns=[lb_arn], WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    ctx.on_cleanup(_drop_lb)
    elbv2.get_waiter("load_balancer_available").wait(
        LoadBalancerArns=[lb_arn], WaiterConfig={"Delay": 2, "MaxAttempts": 300})
    elbv2.modify_load_balancer_attributes(
        LoadBalancerArn=lb_arn,
        Attributes=[{"Key": "zonal_shift.config.enabled", "Value": "true"}],
    )

    def _managed():
        try:
            return arc.get_managed_resource(resourceIdentifier=lb_arn)
        except ClientError as exc:
            # Until ARC registers the load balancer it answers as for an unknown resource.
            if exc.response["Error"]["Code"] in ("AccessDeniedException", "ResourceNotFoundException"):
                return {}
            raise

    resource = _wait_for(_managed, lambda r: len(r.get("appliedWeights", {})) == 2,
                         _REGISTER_WAIT_S, 2.0, "registration of the load balancer with ARC")
    return lb_arn, sorted(resource["appliedWeights"])


def _ok_alarm(ctx):
    """A metric alarm on a metric nobody publishes, treating missing data as fine, settled to OK."""
    cw = ctx.client("cloudwatch")
    name = ctx.unique_name("sim2real-zsc-outcome-")
    cw.put_metric_alarm(
        AlarmName=name,
        Namespace="Sim2Real/PracticeRun",
        MetricName="Unpublished",
        Statistic="Sum",
        Period=60,
        EvaluationPeriods=1,
        Threshold=1.0,
        ComparisonOperator="GreaterThanOrEqualToThreshold",
        TreatMissingData="notBreaching",
        ActionsEnabled=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[name]))
    alarm = _wait_for(lambda: cw.describe_alarms(AlarmNames=[name])["MetricAlarms"][0],
                      lambda a: a["StateValue"] == "OK", _ALARM_WAIT_S, 2.0,
                      "the outcome alarm settling to OK")
    return alarm["AlarmArn"]


def _shifts_for(arc, lb_arn, status=None):
    items = []
    extra = {"status": status} if status else {}
    for page in arc.get_paginator("list_zonal_shifts").paginate(resourceIdentifier=lb_arn, **extra):
        items.extend(page["items"])
    return items


def _end_active_shifts(arc, lb_arn):
    """Cancel every practice run still ACTIVE on the resource, so its configuration can go."""
    for item in _shifts_for(arc, lb_arn):
        if item["status"] == "ACTIVE":
            _undo(lambda sid=item["zonalShiftId"]: arc.cancel_practice_run(zonalShiftId=sid),
                  gone=("ResourceNotFoundException",))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CancelPracticeRun ends an ACTIVE practice run once; a second cancel of the same run is refused
    as a conflict and the run stays CANCELED.

    Reference: https://docs.aws.amazon.com/arc-zonal-shift/latest/api/API_CancelPracticeRun.html
    """
    arc = ctx.client("arc-zonal-shift")
    lb_arn, lb_zones = _registered_nlb(ctx)
    outcome_arn = _ok_alarm(ctx)
    arc.create_practice_run_configuration(
        resourceIdentifier=lb_arn,
        outcomeAlarms=[{"type": "CLOUDWATCH", "alarmIdentifier": outcome_arn}],
    )
    ctx.on_cleanup(lambda: _undo(
        lambda: arc.delete_practice_run_configuration(resourceIdentifier=lb_arn),
        gone=("ResourceNotFoundException",), busy=("ConflictException",)))

    away = lb_zones[1]
    started = arc.start_practice_run(
        resourceIdentifier=lb_arn, awayFrom=away, comment="cancel me twice")
    shift_id = started["zonalShiftId"]
    ctx.on_cleanup(lambda: _end_active_shifts(arc, lb_arn))
    assert started["status"] == "ACTIVE", f"expected ACTIVE on start, got {started['status']!r}"

    first = arc.cancel_practice_run(zonalShiftId=shift_id)
    assert (first["zonalShiftId"], first["status"]) == (shift_id, "CANCELED"), (
        f"expected the first cancel to end the run CANCELED, got {first['status']!r}")

    code, message, reason = _refusal(lambda: arc.cancel_practice_run(zonalShiftId=shift_id))
    expected = ("ConflictException", "You can't update this zonal shift because it's no longer active")
    assert (code, message) == expected, f"expected {expected!r}, got {(code, message)!r}"
    assert reason == "ZonalShiftStatusNotActive", (
        f"expected reason ZonalShiftStatusNotActive, got {reason!r}")

    canceled = _wait_for(lambda: _shifts_for(arc, lb_arn, "CANCELED"),
                         lambda items: any(i["zonalShiftId"] == shift_id for i in items),
                         120.0, 2.0, "ListZonalShifts listing the run under CANCELED")
    assert [i["status"] for i in canceled if i["zonalShiftId"] == shift_id] == ["CANCELED"], (
        f"expected the run listed once as CANCELED, got {len(canceled)} item(s)")
    active = [i for i in _shifts_for(arc, lb_arn, "ACTIVE") if i["zonalShiftId"] == shift_id]
    assert active == [], f"the refused cancel left the run listed as ACTIVE: {len(active)} item(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
