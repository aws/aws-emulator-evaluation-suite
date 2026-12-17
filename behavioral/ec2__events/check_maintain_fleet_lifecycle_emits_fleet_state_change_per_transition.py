"""maintain-fleet-lifecycle-emits-fleet-state-change-per-transition."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "maintain-fleet-lifecycle-emits-fleet-state-change-per-transition"
GROUP = "fleet-events"
SERVICES = ["ec2", "events"]

_FLEET_SOURCE = "aws.ec2fleet"
_STATE_TYPE = "EC2 Fleet State Change"
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_INSTANCE_TYPE = "t3.micro"
_CREATED = {"submitted", "active"}
_MODIFIED = {"modify_in_progress", "modify_succeeded"}
_BUS_ENDED = "cancelled_terminating"
_HISTORY_ENDED = "deleted_terminating"
_EVENT_BUDGET_S = 300.0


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


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 120.0))


def _drain(sqs, url: str, into: list) -> None:
    """Move every message the queue hands out in one receive into ``into`` as parsed events."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    for msg in got.get("Messages", []):
        into.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])


def _await_subtypes(ctx, sqs, url, seen: list, fleet_arn: str, want: set, what: str) -> set:
    """Pull deliveries until the fleet's state-change sub-types include ``want``."""
    deadline = time.monotonic() + _cap(ctx, _EVENT_BUDGET_S)
    while True:
        subs = {e["detail"].get("sub-type") for e in seen
                if e.get("source") == _FLEET_SOURCE and e.get("resources") == [fleet_arn]}
        if want <= subs:
            return subs
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: the rule's queue holds fleet sub-types {sorted(subs)!r}, "
                                 f"missing {sorted(want - subs)!r}")
        _drain(sqs, url, seen)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _fleet_state(ec2, fleet_id: str) -> str:
    fleets = ec2.describe_fleets(FleetIds=[fleet_id])["Fleets"]
    assert [f["FleetId"] for f in fleets] == [fleet_id], f"DescribeFleets by id returned {fleets!r}"
    return fleets[0]["FleetState"]


def _delete_fleet(ec2, fleet_id: str) -> None:
    """Delete the fleet unless it already reads deleted; an unsuccessful deletion raises."""
    try:
        state = _fleet_state(ec2, fleet_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidFleetId.NotFound":
            return
        raise
    if state.startswith("deleted"):
        return
    out = ec2.delete_fleets(FleetIds=[fleet_id], TerminateInstances=True)
    if out.get("UnsuccessfulFleetDeletions"):
        raise AssertionError(f"DeleteFleets refused: {out['UnsuccessfulFleetDeletions']!r}")


def _history(ec2, fleet_id: str, since: datetime) -> set:
    """(time, sub-type, description) of each fleetRequestChange record, time as the bus writes it."""
    subs, kw = set(), {"FleetId": fleet_id, "StartTime": since}
    while True:
        page = ec2.describe_fleet_history(**kw)
        subs |= {(r["Timestamp"].astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                  r["EventInformation"].get("EventSubType"),
                  r["EventInformation"].get("EventDescription"))
                 for r in page.get("HistoryRecords", []) if r.get("EventType") == "fleetRequestChange"}
        if not page.get("NextToken"):
            return subs
        kw["NextToken"] = page["NextToken"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:eventing", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A maintain EC2 Fleet's submit, activation, modification and deletion each reach a default-bus
    rule as an EC2 Fleet State Change naming the fleet's ARN, each one recorded in the fleet's own
    history at the same second with the same description.
    """
    ec2, events, sqs, ssm = (ctx.client("ec2"), ctx.client("events"), ctx.client("sqs"),
                             ctx.client("ssm"))
    since = datetime.now(timezone.utc) - timedelta(minutes=5)

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-fleetq-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    # A probe source shares the rule with EC2 Fleet, so its delivery proves the rule is live
    # before the fleet's first transition.
    probe_source = ctx.unique_name("sim2real.fleetprobe.")
    rule = ctx.unique_name("sim2real-xsvc-fleetrule-")
    rule_arn = events.put_rule(Name=rule, EventPattern=json.dumps({
        "source": [_FLEET_SOURCE, probe_source], "detail-type": [_STATE_TYPE]}),
        State="ENABLED", Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})
    put = events.put_targets(Rule=rule, Targets=[{"Id": "fleet-queue", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, Ids=["fleet-queue"]),
                             "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"PutTargets failed: {put['FailedEntries']!r}"

    seen: list = []
    probe_deadline = time.monotonic() + _cap(ctx, 180.0)
    while not any(e.get("source") == probe_source for e in seen):
        assert time.monotonic() < probe_deadline, "the probe event never reached the rule's queue"
        sent = events.put_events(Entries=[{"Source": probe_source, "DetailType": _STATE_TYPE,
                                           "Detail": json.dumps({"sub-type": "probe"})}])
        assert sent["FailedEntryCount"] == 0, f"PutEvents failed: {sent['Entries']!r}"
        for _ in range(3):
            _drain(sqs, url, seen)

    net = ctx.network()
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_INSTANCE_TYPE!r}: {net.availability_zones!r}"
    image = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    lt_name = ctx.unique_name("sim2real-xsvc-fleetlt-")
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=lt_name,
        LaunchTemplateData={"ImageId": image, "InstanceType": _INSTANCE_TYPE},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                             "InvalidLaunchTemplateId.NotFound"))
    assert lt_id.startswith("lt-"), f"CreateLaunchTemplate returned id {lt_id!r}"

    created = ec2.create_fleet(
        Type="maintain",
        LaunchTemplateConfigs=[{
            "LaunchTemplateSpecification": {"LaunchTemplateId": lt_id, "Version": "$Latest"},
            "Overrides": [{"SubnetId": net.subnets[zones[0]]}]}],
        TargetCapacitySpecification={"TotalTargetCapacity": 0,
                                     "DefaultTargetCapacityType": "on-demand"},
        ExcessCapacityTerminationPolicy="termination",
        TagSpecifications=[{"ResourceType": "fleet", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )
    fleet_id = created["FleetId"]
    ctx.on_cleanup(lambda: _delete_fleet(ec2, fleet_id))
    assert fleet_id.startswith("fleet-"), f"CreateFleet returned id {fleet_id!r}"
    partition = rule_arn.split(":")[1]
    fleet_arn = f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:fleet/{fleet_id}"

    _await_subtypes(ctx, sqs, url, seen, fleet_arn, _CREATED, "after CreateFleet")

    ec2.modify_fleet(FleetId=fleet_id, ExcessCapacityTerminationPolicy="no-termination")
    _await_subtypes(ctx, sqs, url, seen, fleet_arn, _CREATED | _MODIFIED, "after ModifyFleet")
    deadline = time.monotonic() + _cap(ctx, 120.0)
    while (fleet := ec2.describe_fleets(FleetIds=[fleet_id])["Fleets"][0])["FleetState"] != "active":
        assert time.monotonic() < deadline, f"fleet never returned to active: {fleet['FleetState']!r}"
        time.sleep(2)
    assert fleet["ExcessCapacityTerminationPolicy"] == "no-termination", (
        f"the modified fleet reads policy {fleet['ExcessCapacityTerminationPolicy']!r}")

    gone = ec2.delete_fleets(FleetIds=[fleet_id], TerminateInstances=True)
    assert [d["FleetId"] for d in gone["SuccessfulFleetDeletions"]] == [fleet_id], (
        f"DeleteFleets answered {gone!r}")
    subs = _await_subtypes(ctx, sqs, url, seen, fleet_arn, _CREATED | _MODIFIED | {_BUS_ENDED},
                           "after DeleteFleets")
    after = _fleet_state(ec2, fleet_id)
    assert after.startswith("deleted"), f"the deleted fleet reads state {after!r}"
    refused = _refusal(lambda: ec2.modify_fleet(
        FleetId=fleet_id, ExcessCapacityTerminationPolicy="termination"))
    assert refused == ("FleetNotInModifiableState", f"Fleet Request: {fleet_id} is not in a modifiable state."), (
        f"ModifyFleet on the deleted fleet answered {refused!r}")

    mine = [e for e in seen if e.get("source") == _FLEET_SOURCE and e.get("resources") == [fleet_arn]]
    shapes = {(e.get("detail-type"), e.get("account"), e.get("region")) for e in mine}
    assert shapes == {(_STATE_TYPE, ctx.account, ctx.region)}, (
        f"fleet events carry (detail-type, account, region) {sorted(shapes)!r}")
    assert all("sub-type" in e["detail"] for e in mine), (
        f"fleet state-change details carry keys {sorted({k for e in mine for k in e['detail']})!r}")

    want_history = _CREATED | _MODIFIED | {_HISTORY_ENDED}
    deadline = time.monotonic() + _cap(ctx, 180.0)
    while True:
        history = _history(ec2, fleet_id, since)
        if want_history <= {sub for _, sub, _ in history}:
            break
        assert time.monotonic() < deadline, (
            f"DescribeFleetHistory records {sorted(history, key=str)!r}; "
            f"the rule delivered {sorted(subs)!r}")
        time.sleep(2)
    # The bus names the deletion cancelled_terminating where the history names it
    # deleted_terminating; every other transition carries one sub-type in both views.
    renamed = {_BUS_ENDED: _HISTORY_ENDED}
    delivered = {(e["time"], renamed.get(e["detail"]["sub-type"], e["detail"]["sub-type"]),
                  e["detail"].get("description")) for e in mine}
    missing = delivered - history
    assert not missing, (f"delivered transitions {sorted(missing, key=str)!r} are absent from "
                         f"{sorted(history, key=str)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
