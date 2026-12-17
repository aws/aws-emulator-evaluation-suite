"""refresh-checkpoint-event-after-one-replacement-skips-the-lower-checkpoint."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refresh-checkpoint-event-after-one-replacement-skips-the-lower-checkpoint"
GROUP = "instance-refresh"
SERVICES = ["autoscaling", "events"]

_TYPE = "t3.micro"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_CHECKPOINT = "EC2 Auto Scaling Instance Refresh Checkpoint Reached"
_HOLD_S = 3600
_IN_PROGRESS = ("An Instance Refresh is already in progress and blocks the execution of this "
                "Instance Refresh.")
_TAG = {"Key": "sim2real", "Value": CHECK}
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_INSTANCE_ID = re.compile(r"i-[0-9a-f]+")
_QUIET_S = 60.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _until(ctx, probe, what: str, wanted: float = 600.0):
    """Poll ``probe()`` until it returns something truthy; raise when it never does."""
    left = ctx.time_left()
    end = time.monotonic() + (wanted if left is None else max(5.0, min(wanted, left - 120.0)))
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > end:
            raise AssertionError(f"never saw {what}")
        time.sleep(2)


def _zone(ec2) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    return zones[0]


def _delete_subnet(ec2, subnet_id: str) -> None:
    """Delete the subnet once terminated instances have released their interfaces."""
    for attempt in range(10):
        try:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSubnetID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 20))


def _remove_group(asg, name: str) -> None:
    """Force-delete the group when it still lists, then wait until it lists no more."""
    if asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    end = time.monotonic() + 600
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > end:
            raise AssertionError(f"group {name!r} still listed 600 s after its delete")
        time.sleep(5)  # poll-interval: a group delete waits on instance termination


def _stop_refresh(asg, name: str) -> None:
    """Cancel an active refresh while the group still exists."""
    if not asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        return
    _teardown(lambda: asg.cancel_instance_refresh(AutoScalingGroupName=name),
              "ActiveInstanceRefreshNotFound")()


def _in_service(asg, name: str) -> set[str]:
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"describing {name!r} returned {len(groups)} groups"
    return {i["InstanceId"] for i in groups[0]["Instances"] if i["LifecycleState"] == "InService"}


def _refresh(asg, name: str, refresh_id: str) -> dict:
    found = asg.describe_instance_refreshes(
        AutoScalingGroupName=name, InstanceRefreshIds=[refresh_id])["InstanceRefreshes"]
    assert len(found) == 1, f"refresh lookup returned {len(found)} entries"
    return found[0]


def _checkpoint_queue(ctx, sqs, events, group: str) -> str:
    """A queue that the default bus fills with this group's checkpoint events."""
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-irc-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    rule = ctx.unique_name("sim2real-xsvc-irc-")
    pattern = {"source": ["aws.autoscaling"], "detail-type": [_CHECKPOINT],
               "detail": {"AutoScalingGroupName": [group]}}
    rule_arn = events.put_rule(Name=rule, EventPattern=json.dumps(pattern), State="ENABLED",
                               Tags=[_TAG])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})
    events.put_targets(Rule=rule, Targets=[{"Id": "checkpoints", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, Ids=["checkpoints"]),
                             "ResourceNotFoundException"))
    return url


def _drain(sqs, url: str) -> list[dict]:
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    out = []
    for msg in got.get("Messages", []):
        out.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return out


@tags("axis:happy-path", "cap:c3", "concern:eventing", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A two-instance refresh at 50% minimum healthy replaces one instance, skips checkpoint 10
    and announces checkpoint 40 on EventBridge, holding the other original until it is cancelled.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/asg-adding-checkpoints-instance-refresh.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    group = ctx.unique_name("sim2real-xsvc-irc-")

    zone = _zone(ec2)
    vpc = ec2.create_vpc(CidrBlock="10.84.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [_TAG]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.84.1.0/24", AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": [_TAG]}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_subnet(ec2, subnet))
    image = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    template = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-xsvc-irc-"),
        LaunchTemplateData={"ImageId": image, "InstanceType": _TYPE, "TagSpecifications": [
            {"ResourceType": "instance", "Tags": [_TAG]},
            {"ResourceType": "volume", "Tags": [_TAG]}]},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": [_TAG]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=template),
                             "InvalidLaunchTemplateId.NotFound"))
    url = _checkpoint_queue(ctx, sqs, events, group)

    asg.create_auto_scaling_group(
        AutoScalingGroupName=group, MinSize=2, MaxSize=2, DesiredCapacity=2,
        LaunchTemplate={"LaunchTemplateId": template, "Version": "$Latest"},
        VPCZoneIdentifier=subnet, HealthCheckGracePeriod=0,
        Tags=[{**_TAG, "PropagateAtLaunch": True}])
    ctx.on_cleanup(lambda: _remove_group(asg, group))
    originals = _until(ctx, lambda: (lambda s: s if len(s) == 2 else None)(_in_service(asg, group)),
                       "two InService instances")
    assert all(_INSTANCE_ID.fullmatch(i) for i in originals), (
        f"{sum(not _INSTANCE_ID.fullmatch(i) for i in originals)} original instance id(s) are not i-<hex>")

    prefs = {"MinHealthyPercentage": 50, "InstanceWarmup": 0, "SkipMatching": False,
             "CheckpointPercentages": [10, 40, 100], "CheckpointDelay": _HOLD_S}
    refresh_id = asg.start_instance_refresh(
        AutoScalingGroupName=group, Preferences=prefs)["InstanceRefreshId"]
    ctx.on_cleanup(lambda: _stop_refresh(asg, group))
    assert _UUID.fullmatch(refresh_id), (
        f"refresh id of {len(refresh_id)} chars is not a lowercase UUID")
    second = _refused(lambda: asg.start_instance_refresh(
        AutoScalingGroupName=group, Preferences=prefs))
    code, message = second
    assert (code, message) == ("InstanceRefreshInProgress", _IN_PROGRESS), (
        f"a second start while one runs got {second!r}")

    seen: list[dict] = []
    _until(ctx, lambda: seen.extend(_drain(sqs, url)) or seen, "a checkpoint event", 900.0)
    first = seen[0]
    detail = first["detail"]
    assert (detail["InstanceRefreshId"], detail["AutoScalingGroupName"]) == (refresh_id, group), (
        f"checkpoint event names refresh/group {(detail['InstanceRefreshId'], detail['AutoScalingGroupName'])!r}")
    assert (detail["CheckpointPercentage"], detail["CheckpointDelay"]) == ("40", str(_HOLD_S)), (
        f"first checkpoint event carried percentage/delay "
        f"{(detail['CheckpointPercentage'], detail['CheckpointDelay'])!r}, expected 40 and {_HOLD_S}")

    state = _until(ctx, lambda: (lambda r: r if r.get("PercentageComplete") == 50 else None)(
        _refresh(asg, group, refresh_id)), "the refresh reporting 50 percent complete")
    assert (state["Status"], state["InstancesToUpdate"]) == ("InProgress", 1), (
        f"refresh at its checkpoint reads status/to-update {(state['Status'], state['InstancesToUpdate'])!r}")
    members = _until(ctx, lambda: (lambda s: s if len(s) == 2 else None)(_in_service(asg, group)),
                     "two InService members at the checkpoint")
    assert all(_INSTANCE_ID.fullmatch(i) for i in members), (
        f"{sum(not _INSTANCE_ID.fullmatch(i) for i in members)} member instance id(s) are not i-<hex>")
    kept = members & originals
    assert len(kept) == 1, (
        f"at the checkpoint {len(kept)} of 2 original instances remain; 50% minimum healthy "
        f"allows exactly one replacement")

    quiet_end = time.monotonic() + _QUIET_S
    while time.monotonic() < quiet_end:  # a bounded window for any further checkpoint event
        seen.extend(_drain(sqs, url))
    held = sorted(e["detail"]["CheckpointPercentage"] for e in seen)
    assert held == ["40"] * len(held), (
        f"while held at the checkpoint the refresh announced percentages {held!r}; only 40 is due")

    asg.cancel_instance_refresh(AutoScalingGroupName=group)
    final = _until(ctx, lambda: (lambda r: r if r["Status"] == "Cancelled" else None)(
        _refresh(asg, group, refresh_id)), "the refresh Cancelled")
    assert final["PercentageComplete"] == 50, (
        f"cancelled refresh reports {final['PercentageComplete']!r} percent complete")
    after = _in_service(asg, group)
    assert after & originals == kept, (
        f"after cancel the group keeps {len(after & originals)} original(s); the untouched one must stay")
    seen.extend(_drain(sqs, url))
    marks = sorted(e["detail"]["CheckpointPercentage"] for e in seen)
    assert marks == ["40"] * len(marks), f"checkpoint events carried percentages {marks!r}"
    _remove_group(asg, group)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
