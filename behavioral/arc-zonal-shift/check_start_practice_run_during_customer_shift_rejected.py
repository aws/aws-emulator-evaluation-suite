"""start-practice-run-during-customer-shift-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-practice-run-during-customer-shift-rejected"
GROUP = "practice-run"
SERVICES = ["arc-zonal-shift"]

_ENROL_BUDGET_S = 600.0
_SETTLE_BUDGET_S = 300.0


def _refused(call):
    """The (code, message, reason) a refused call answers with; a call that succeeds fails here."""
    try:
        answer = call()
    except ClientError as exc:
        body = exc.response.get("Error", {})
        return body.get("Code"), body.get("Message"), exc.response.get("reason")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _until(read, ready, budget_s, what):
    """Re-read, backing off from 2 s to 10 s, until ready(value) holds; raise when the budget is spent."""
    stop = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() >= stop:
            raise AssertionError(f"gave up waiting for {what}; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _guarded(call, gone, wait_on=()):
    """Run a delete; a gone code means done, a wait_on code is retried with backoff, else raise."""
    delay = 2.0
    for _attempt in range(9):
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone:
                return
            if code not in wait_on:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    call()


def _shifts(arc, resource, status="ACTIVE"):
    """Every zonal shift in one status ARC lists for one resource, across pages."""
    found = []
    pages = arc.get_paginator("list_zonal_shifts").paginate(resourceIdentifier=resource,
                                                             status=status)
    for page in pages:
        found.extend(page["items"])
    return found


def _enrolled_nlb(ctx):
    """An internal two-zone NLB with zonal shift switched on, once ARC reports both zone weights."""
    ec2, elbv2 = ctx.client("ec2"), ctx.client("elbv2")
    arc = ctx.client("arc-zonal-shift")
    by_zone = {}
    for subnet in ec2.describe_subnets(SubnetIds=list(ctx.network().subnet_ids))["Subnets"]:
        by_zone.setdefault(subnet["AvailabilityZoneId"], subnet["SubnetId"])
    zone_ids = sorted(by_zone)[:2]
    assert len(zone_ids) == 2, f"two zones are needed, the network offers {sorted(by_zone)!r}"

    name = ctx.unique_name("sim2real-azsc")[:32].rstrip("-")
    created = elbv2.create_load_balancer(
        Name=name, Type="network", Scheme="internal",
        Subnets=[by_zone[z] for z in zone_ids],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["LoadBalancers"][0]
    arn = created["LoadBalancerArn"]
    lb_shape = (rf"arn:[^:]+:elasticloadbalancing:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
                rf":loadbalancer/net/{re.escape(name)}/[0-9a-f]+")
    assert re.fullmatch(lb_shape, arn), f"malformed load balancer ARN {arn!r}"

    def _remove(lb=arn):
        _guarded(lambda: elbv2.delete_load_balancer(LoadBalancerArn=lb),
                 gone=("LoadBalancerNotFound",), wait_on=("ResourceInUse",))
        elbv2.get_waiter("load_balancers_deleted").wait(
            LoadBalancerArns=[lb], WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    ctx.on_cleanup(_remove)
    _until(lambda: elbv2.describe_load_balancers(LoadBalancerArns=[arn])["LoadBalancers"][0]["State"],
           lambda state: state["Code"] == "active", _ENROL_BUDGET_S, "the load balancer to be active")
    elbv2.modify_load_balancer_attributes(
        LoadBalancerArn=arn, Attributes=[{"Key": "zonal_shift.config.enabled", "Value": "true"}])

    def _weights():
        try:
            return arc.get_managed_resource(resourceIdentifier=arn).get("appliedWeights", {})
        except ClientError as exc:
            # A load balancer ARC has not registered yet is answered like one it never knew.
            if exc.response["Error"]["Code"] in ("AccessDeniedException", "ResourceNotFoundException"):
                return {}
            raise

    weights = _until(_weights, lambda w: sorted(w) == zone_ids, _ENROL_BUDGET_S,
                     "ARC to report weights for both zones of the load balancer")
    return arn, sorted(weights)


def _quiet_alarm(ctx):
    """A CloudWatch alarm on a metric no one writes, missing data not breaching, polled to OK."""
    cw = ctx.client("cloudwatch")
    name = ctx.unique_name("sim2real-azsc-quiet-")
    cw.put_metric_alarm(
        AlarmName=name, Namespace="Sim2Real/ZonalShiftChecks", MetricName="NeverWritten",
        Statistic="Maximum", Period=60, EvaluationPeriods=1, Threshold=10.0,
        ComparisonOperator="GreaterThanThreshold", TreatMissingData="notBreaching",
        ActionsEnabled=False, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: cw.delete_alarms(AlarmNames=[n]))
    alarm = _until(lambda: cw.describe_alarms(AlarmNames=[name])["MetricAlarms"],
                   lambda found: bool(found) and found[0]["StateValue"] == "OK",
                   _SETTLE_BUDGET_S, "the outcome alarm to reach OK")
    alarm_arn = alarm[0]["AlarmArn"]
    alarm_shape = (rf"arn:[^:]+:cloudwatch:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
                   rf":alarm:{re.escape(name)}")
    assert re.fullmatch(alarm_shape, alarm_arn), f"malformed alarm ARN {alarm_arn!r}"
    return alarm_arn


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """While a customer zonal shift is active on a resource, StartPracticeRun is refused with
    ConflictException and starts no practice run; once that shift is cancelled the same call starts one.

    Reference: https://docs.aws.amazon.com/r53recovery/latest/dg/arc-zonal-autoshift.how-it-works.precedence.html
    """
    arc = ctx.client("arc-zonal-shift")
    lb_arn, zone_ids = _enrolled_nlb(ctx)
    alarm_arn = _quiet_alarm(ctx)
    arc.create_practice_run_configuration(
        resourceIdentifier=lb_arn,
        outcomeAlarms=[{"type": "CLOUDWATCH", "alarmIdentifier": alarm_arn}],
    )
    ctx.on_cleanup(lambda r=lb_arn: _guarded(
        lambda: arc.delete_practice_run_configuration(resourceIdentifier=r),
        gone=("ResourceNotFoundException",), wait_on=("ConflictException",)))

    def _end_every_shift(r=lb_arn):
        for item in _shifts(arc, r):
            if item["status"] != "ACTIVE":
                continue
            sid = item["zonalShiftId"]
            if item.get("shiftType") == "PRACTICE_RUN":
                _guarded(lambda: arc.cancel_practice_run(zonalShiftId=sid),
                         gone=("ResourceNotFoundException",))
            else:
                _guarded(lambda: arc.cancel_zonal_shift(zonalShiftId=sid),
                         gone=("ResourceNotFoundException",))

    away = zone_ids[0]
    manual = arc.start_zonal_shift(resourceIdentifier=lb_arn, awayFrom=away, expiresIn="20m",
                                   comment="customer shift holding the resource")
    ctx.on_cleanup(_end_every_shift)
    manual_id = manual["zonalShiftId"]
    assert re.fullmatch(r"[A-Za-z0-9-]{6,36}", manual_id), f"malformed zonal shift id {manual_id!r}"
    assert manual["status"] == "ACTIVE", f"the customer shift started as {manual['status']!r}"

    code, message, reason = _refused(lambda: arc.start_practice_run(
        resourceIdentifier=lb_arn, awayFrom=away, comment="practice during a customer shift"))
    expected = ("ConflictException", "There's already an active zonal shift for that resource.",
                "ZonalShiftAlreadyExists")
    assert (code, message, reason) == expected, f"expected {expected!r}, got {(code, message, reason)!r}"

    listed = _shifts(arc, lb_arn)
    practice = [s for s in listed if s.get("shiftType") == "PRACTICE_RUN"]
    assert practice == [], f"the refused call left an active practice run: {practice!r}"
    over = [s for st in ("CANCELED", "EXPIRED") for s in _shifts(arc, lb_arn, status=st)
            if s.get("shiftType") == "PRACTICE_RUN"]
    assert over == [], f"the refused call left an ended practice run: {over!r}"
    assert [s["zonalShiftId"] for s in listed if s["status"] == "ACTIVE"] == [manual_id], (
        f"expected only the customer shift ACTIVE, ListZonalShifts gave {listed!r}")

    ended = arc.cancel_zonal_shift(zonalShiftId=manual_id)
    assert ended["status"] == "CANCELED", f"cancelling the customer shift gave {ended['status']!r}"
    started = arc.start_practice_run(
        resourceIdentifier=lb_arn, awayFrom=away, comment="practice during a customer shift")
    practice_id = started["zonalShiftId"]
    assert re.fullmatch(r"[A-Za-z0-9-]{6,36}", practice_id) and practice_id != manual_id, (
        f"expected a new well-formed practice run id, got {practice_id!r}")
    assert (started["status"], started["awayFrom"]) == ("ACTIVE", away), (
        f"expected an ACTIVE practice run away from {away!r}, got "
        f"{(started['status'], started['awayFrom'])!r}")

    # Without registered targets the practice run may end on its capacity check within a minute,
    # so the run is looked up among ended shifts as well as active ones.
    def _lookup():
        seen = [i for st in ("ACTIVE", "EXPIRED") for i in _shifts(arc, lb_arn, status=st)]
        return next((i for i in seen if i["zonalShiftId"] == practice_id), {})

    entry = _until(_lookup, bool, 120.0, "the started practice run to be listed")
    assert (entry["shiftType"], entry["awayFrom"]) == ("PRACTICE_RUN", away), (
        f"expected the new shift listed as a PRACTICE_RUN away from {away!r}, got {entry!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
