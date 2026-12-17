"""practice-run-outcome-alarm-identifier-length-limit-rejected."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "practice-run-outcome-alarm-identifier-length-limit-rejected"
GROUP = "validation"
SERVICES = ["arc-zonal-shift"]


def _tags(name):
    return [{"Key": "sim2real", "Value": name}]


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an accepted call raises, quoting its answer."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call was accepted: {result!r}")


def _drop_config(arc, arn):
    try:
        arc.delete_practice_run_configuration(resourceIdentifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _wait_gone(read, budget_s):
    deadline = time.monotonic() + budget_s
    while read():
        if time.monotonic() > deadline:
            raise AssertionError(f"still present after {budget_s:.0f}s")
        time.sleep(2)


def _network(ctx, ec2, name):
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"need two available zones in {ctx.region}, found {zones!r}"
    vpc = ec2.create_vpc(
        CidrBlock="10.77.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _tags(name)}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _drop_vpc(ec2, vpc))
    subnets = []
    for idx, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(
            VpcId=vpc,
            CidrBlock=f"10.77.{idx + 8}.0/24",
            AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": _tags(name)}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _drop_subnet(ec2, s))
        subnets.append(sid)
    return subnets


def _drop_subnet(ec2, subnet_id):
    flt = [{"Name": "subnet-id", "Values": [subnet_id]}]
    _wait_gone(lambda: ec2.describe_network_interfaces(Filters=flt)["NetworkInterfaces"], 600.0)
    try:
        ec2.delete_subnet(SubnetId=subnet_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSubnetID.NotFound":
            raise


def _drop_vpc(ec2, vpc_id):
    try:
        ec2.delete_vpc(VpcId=vpc_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVpcID.NotFound":
            raise


def _lb_present(elbv2, arn):
    try:
        elbv2.describe_load_balancers(LoadBalancerArns=[arn])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
            return False
        raise
    return True


def _drop_lb(elbv2, arn):
    try:
        elbv2.delete_load_balancer(LoadBalancerArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
            raise
    _wait_gone(lambda: _lb_present(elbv2, arn), 300.0)


def _managed_nlb(ctx, name):
    """An internal NLB opted in to zonal shift, returned once ARC lists its zone weights."""
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    arc = ctx.client("arc-zonal-shift")
    subnets = _network(ctx, ec2, name)
    lb_name = name.replace("_", "-")[:32].rstrip("-")
    arn = elbv2.create_load_balancer(
        Name=lb_name, Subnets=subnets, Scheme="internal", Type="network", Tags=_tags(name)
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(lambda: _drop_lb(elbv2, arn))
    nlb_form = (
        rf"arn:aws:elasticloadbalancing:{re.escape(ctx.region)}:{ctx.account}:"
        rf"loadbalancer/net/{re.escape(lb_name)}/[0-9a-f]{{16}}"
    )
    assert re.fullmatch(nlb_form, arn), f"load balancer ARN has an unexpected form: {arn!r}"
    elbv2.get_waiter("load_balancer_available").wait(
        LoadBalancerArns=[arn], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
    )
    elbv2.modify_load_balancer_attributes(
        LoadBalancerArn=arn, Attributes=[{"Key": "zonal_shift.config.enabled", "Value": "true"}]
    )
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(900.0, left - 300.0))
    while True:
        try:
            if arc.get_managed_resource(resourceIdentifier=arn).get("appliedWeights"):
                return arn
        except ClientError as exc:
            # ARC answers AccessDeniedException until it has registered the load balancer.
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"ARC never listed load balancer {lb_name!r} as managed")
        time.sleep(2)


def _alarm(ctx, name):
    cw = ctx.client("cloudwatch")
    cw.put_metric_alarm(
        AlarmName=name, Namespace="AWS/NetworkELB", MetricName="UnHealthyHostCount",
        Statistic="Maximum", Period=60, EvaluationPeriods=1, Threshold=1.0,
        ComparisonOperator="GreaterThanOrEqualToThreshold", ActionsEnabled=False, Tags=_tags(name),
    )
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[name]))
    alarm_arn = cw.describe_alarms(AlarmNames=[name])["MetricAlarms"][0]["AlarmArn"]
    region = re.escape(ctx.region)
    alarm_form = rf"arn:aws:cloudwatch:{region}:{ctx.account}:alarm:{re.escape(name)}"
    assert re.fullmatch(alarm_form, alarm_arn), f"alarm ARN has an unexpected form: {alarm_arn!r}"
    return alarm_arn


def _length_error(bound):
    return (
        "ValidationException",
        "1 validation error detected: Value at 'outcomeAlarms.1.member.alarmIdentifier' failed "
        f"to satisfy constraint: Member must have length {bound}",
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An outcome alarm identifier over 1024 or under 8 characters fails length validation, while
    one of exactly 1024 passes it and is judged as an alarm instead; a real alarm ARN is stored.
    """
    arc = ctx.client("arc-zonal-shift", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-arcal-")
    lb = _managed_nlb(ctx, name)
    alarm_arn = _alarm(ctx, name)

    prefix = f"arn:aws:cloudwatch:{ctx.region}:{ctx.account}:alarm:"
    at_limit = prefix + "a" * (1024 - len(prefix))
    over_limit = at_limit + "a"
    assert (len(at_limit), len(over_limit)) == (1024, 1025), "identifier lengths drifted"

    def create(identifier):
        return arc.create_practice_run_configuration(
            resourceIdentifier=lb,
            outcomeAlarms=[{"type": "CLOUDWATCH", "alarmIdentifier": identifier}],
        )

    ctx.on_cleanup(lambda: _drop_config(arc, lb))
    got = _refusal(lambda: create(over_limit))
    want = _length_error("less than or equal to 1024")
    assert got == want, f"1025-character identifier: expected {want!r}, got {got!r}"

    got = _refusal(lambda: create("abcdefg"))
    want = _length_error("greater than or equal to 8")
    assert got == want, f"7-character identifier: expected {want!r}, got {got!r}"

    # At the bound the length check passes and the value is judged as an alarm ARN.
    got = _refusal(lambda: create(at_limit))
    want = (
        "ValidationException",
        "Invalid alarm condition: 'Provide a valid Amazon Cloudwatch alarm ARN or other valid "
        "supported alarm'",
    )
    assert got == want, f"1024-character identifier: expected {want!r}, got {got!r}"

    before = arc.get_managed_resource(resourceIdentifier=lb)
    stored = (before.get("practiceRunConfiguration") or {}).get("outcomeAlarms")
    assert not stored, f"a refused create left outcome alarms on the resource: {stored!r}"

    created = create(alarm_arn)
    echoed = created["practiceRunConfiguration"]["outcomeAlarms"]
    want_alarms = [{"type": "CLOUDWATCH", "alarmIdentifier": alarm_arn}]
    assert echoed == want_alarms, f"create answered outcome alarms {echoed!r}"
    after = arc.get_managed_resource(resourceIdentifier=lb)
    stored = after["practiceRunConfiguration"]["outcomeAlarms"]
    assert stored == want_alarms, f"GetManagedResource reads outcome alarms {stored!r}"
    assert after["zonalAutoshiftStatus"] == "DISABLED", (
        f"zonal autoshift after a practice run configuration alone: {after['zonalAutoshiftStatus']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
