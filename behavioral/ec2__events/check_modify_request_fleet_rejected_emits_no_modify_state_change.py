"""modify-request-fleet-rejected-emits-no-modify-state-change."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-request-fleet-rejected-emits-no-modify-state-change"
GROUP = "fleet-events"
SERVICES = ["ec2", "events"]

_SOURCE = "aws.ec2fleet"
_DETAIL_TYPE = "EC2 Fleet State Change"
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_INSTANCE_TYPE = "t3.micro"
_MODIFY_SUBTYPES = {"modify_in_progress", "modify_succeeded"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _bounded(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 120.0))


class _Deliveries:
    """The rule's queue read into one growing list of parsed events."""

    def __init__(self, sqs, url: str) -> None:
        self._sqs, self._url, self.all = sqs, url, []

    def read(self) -> None:
        reply = self._sqs.receive_message(QueueUrl=self._url, MaxNumberOfMessages=10,
                                          WaitTimeSeconds=2)
        for msg in reply.get("Messages", []):
            self.all.append(json.loads(msg["Body"]))
            self._sqs.delete_message(QueueUrl=self._url, ReceiptHandle=msg["ReceiptHandle"])

    def subtypes(self, arn: str) -> set:
        return {e["detail"].get("sub-type") for e in self.all
                if e.get("source") == _SOURCE and e.get("resources") == [arn]}

    def wait_for(self, ctx, arn: str, want: set, budget_s: float = 300.0) -> None:
        deadline = time.monotonic() + _bounded(ctx, budget_s)
        while not want <= self.subtypes(arn):
            assert time.monotonic() < deadline, (
                f"fleet {arn.rsplit('/', 1)[-1][:12]}... delivered {sorted(self.subtypes(arn))!r}, "
                f"missing {sorted(want - self.subtypes(arn))!r}")
            self.read()


def _delete_fleet(ec2, fleet_id: str) -> None:
    """Delete the fleet unless it already reads deleted; an unsuccessful deletion raises."""
    try:
        fleets = ec2.describe_fleets(FleetIds=[fleet_id])["Fleets"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidFleetId.NotFound":
            return
        raise
    if fleets and fleets[0]["FleetState"].startswith("deleted"):
        return
    out = ec2.delete_fleets(FleetIds=[fleet_id], TerminateInstances=True)
    if out.get("UnsuccessfulFleetDeletions"):
        raise AssertionError(f"DeleteFleets refused: {out['UnsuccessfulFleetDeletions']!r}")


def _terminate(ec2, instance: str) -> None:
    """Terminate the fleet's instance and wait until it reads terminated."""
    try:
        ec2.terminate_instances(InstanceIds=[instance])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise
    ec2.get_waiter("instance_terminated").wait(InstanceIds=[instance],
                                               WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _modify_history(ec2, fleet_id: str, since: datetime) -> set:
    found, kw = set(), {"FleetId": fleet_id, "StartTime": since}
    while True:
        page = ec2.describe_fleet_history(**kw)
        found |= {r["EventInformation"].get("EventSubType") for r in page.get("HistoryRecords", [])
                  if r["EventInformation"].get("EventSubType") in _MODIFY_SUBTYPES}
        if not page.get("NextToken"):
            return found
        kw["NextToken"] = page["NextToken"]


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:eventing", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """ModifyFleet refuses a request-type fleet with FleetNotInModifiableState, and it emits no
    modify State Change while a maintain twin given the same call emits both modify sub-types.
    """
    ec2, events, sqs, ssm = (ctx.client("ec2"), ctx.client("events"), ctx.client("sqs"),
                             ctx.client("ssm"))
    since = datetime.now(timezone.utc) - timedelta(minutes=5)

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-fleetmod-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    # Events from a source of the check's own share the rule, so the rule is shown live before
    # either fleet exists.
    marker = ctx.unique_name("sim2real.fleetmod.")
    rule = ctx.unique_name("sim2real-xsvc-fleetmod-")
    rule_arn = events.put_rule(Name=rule, EventPattern=json.dumps({
        "source": [_SOURCE, marker], "detail-type": [_DETAIL_TYPE]}),
        State="ENABLED", Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})
    added = events.put_targets(Rule=rule, Targets=[{"Id": "mod-queue", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, Ids=["mod-queue"]),
                             "ResourceNotFoundException"))
    assert added["FailedEntryCount"] == 0, f"PutTargets failed: {added['FailedEntries']!r}"

    inbox = _Deliveries(sqs, url)
    live_by = time.monotonic() + _bounded(ctx, 180.0)
    while not any(e.get("source") == marker for e in inbox.all):
        assert time.monotonic() < live_by, "the rule never delivered the check's own event"
        sent = events.put_events(Entries=[{"Source": marker, "DetailType": _DETAIL_TYPE,
                                           "Detail": json.dumps({"sub-type": "marker"})}])
        assert sent["FailedEntryCount"] == 0, f"PutEvents failed: {sent['Entries']!r}"
        for _ in range(3):
            inbox.read()

    net = ctx.network()
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_INSTANCE_TYPE!r}: {net.availability_zones!r}"
    template_id = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-xsvc-fleetmod-"),
        LaunchTemplateData={"ImageId": ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"],
                            "InstanceType": _INSTANCE_TYPE,
                            "TagSpecifications": [{"ResourceType": rtype,
                                                   "Tags": [{"Key": "sim2real", "Value": CHECK}]}
                                                  for rtype in ("instance", "volume")]},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
                             "InvalidLaunchTemplateId.NotFound"))
    assert template_id.startswith("lt-"), f"CreateLaunchTemplate returned id {template_id!r}"

    partition = rule_arn.split(":")[1]
    arns = {}
    # The request fleet holds one instance so it stays active; an empty one completes at once.
    for kind, capacity in (("maintain", 0), ("request", 1)):
        fid = ec2.create_fleet(
            Type=kind,
            LaunchTemplateConfigs=[{
                "LaunchTemplateSpecification": {"LaunchTemplateId": template_id,
                                                "Version": "$Latest"},
                "Overrides": [{"SubnetId": net.subnets[zones[0]]}]}],
            TargetCapacitySpecification={"TotalTargetCapacity": capacity,
                                         "DefaultTargetCapacityType": "on-demand"},
            ExcessCapacityTerminationPolicy="termination",
            TagSpecifications=[{"ResourceType": "fleet",
                                "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
        )["FleetId"]
        ctx.on_cleanup(lambda fid=fid: _delete_fleet(ec2, fid))
        assert fid.startswith("fleet-"), f"CreateFleet ({kind}) returned id {fid!r}"
        arns[kind] = (fid, f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:fleet/{fid}")
    (twin, twin_arn), (target, target_arn) = arns["maintain"], arns["request"]
    inbox.wait_for(ctx, twin_arn, {"submitted", "active"})
    inbox.wait_for(ctx, target_arn, {"submitted", "active"})

    deadline = time.monotonic() + _bounded(ctx, 300.0)
    while True:
        held = ec2.describe_fleet_instances(FleetId=target)["ActiveInstances"]
        if held:
            break
        assert time.monotonic() < deadline, "the request fleet never launched its instance"
        time.sleep(2)
    instance = held[0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate(ec2, instance))
    assert len(held) == 1, f"the one-instance request fleet holds {len(held)} instances"
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance), f"the fleet's instance id reads {instance!r}"
    before = ec2.describe_fleets(FleetIds=[target])["Fleets"][0]["FleetState"]
    assert before == "active", f"the fulfilled request fleet reads {before!r} before the modify"
    code, message = _error(lambda: ec2.modify_fleet(
        FleetId=target, ExcessCapacityTerminationPolicy="no-termination"))
    assert (code, message) == ("FleetNotInModifiableState",
                               f"Fleet Request: {target} is not a modifiable fleet request type."), (
        f"ModifyFleet on the request fleet answered {code!r}: {message!r}")

    started = time.monotonic()
    ec2.modify_fleet(FleetId=twin, ExcessCapacityTerminationPolicy="no-termination")
    inbox.wait_for(ctx, twin_arn, _MODIFY_SUBTYPES)
    latency = time.monotonic() - started
    hold_until = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < hold_until:
        inbox.read()
    leaked = inbox.subtypes(target_arn) & _MODIFY_SUBTYPES
    assert not leaked, f"the refused request fleet still delivered {sorted(leaked)!r}"

    fleets = {f["FleetId"]: f for f in ec2.describe_fleets(FleetIds=[twin, target])["Fleets"]}
    got = {k: (fleets[fid]["FleetState"], fleets[fid]["ExcessCapacityTerminationPolicy"])
           for k, fid in (("twin", twin), ("target", target))}
    assert got == {"twin": ("active", "no-termination"), "target": ("active", "termination")}, (
        f"(state, excess-capacity policy) per fleet after the modifies: {got!r}")
    deadline = time.monotonic() + _bounded(ctx, 180.0)
    while _modify_history(ec2, twin, since) != _MODIFY_SUBTYPES:
        assert time.monotonic() < deadline, "the maintain twin's history never recorded its modify"
        time.sleep(2)
    target_history = _modify_history(ec2, target, since)
    assert target_history == set(), f"the request fleet's history records {target_history!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
