"""create-fleet-instant-tagged-delete-terminates."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-fleet-instant-tagged-delete-terminates"
GROUP = "fleet"
SERVICES = ["ec2"]

_OVERRIDE_TYPE = "t3.micro"
_TEMPLATE_TYPE = "t3.small"


class _FleetCleanup:
    """Deletes the fleet with its instance unless the body already did, then waits for the
    instance to terminate; any unsuccessful deletion raises."""

    def __init__(self, ec2, fleet_id: str) -> None:
        self.ec2 = ec2
        self.fleet_id = fleet_id
        self.instance_id: str | None = None
        self.deleted = False

    def __call__(self) -> None:
        if not self.deleted:
            outcome = self.ec2.delete_fleets(FleetIds=[self.fleet_id], TerminateInstances=True)
            failures = outcome.get("UnsuccessfulFleetDeletions", [])
            if failures:
                raise AssertionError(f"teardown: DeleteFleets left {self.fleet_id} undeleted: {failures!r}")
        if self.instance_id is not None:
            _poll(
                lambda: _instance_state(self.ec2, self.instance_id),
                lambda state: state in ("terminated", "<gone>"),
                limit_s=600.0, every_s=5.0,
                label=f"teardown: instance {self.instance_id} terminating",
            )


def _poll(read, done, *, limit_s: float, every_s: float, label: str):
    """Repeat read() until done(value) holds; on timeout raise with the label and last value."""
    stop_at = time.monotonic() + limit_s
    value = None
    while time.monotonic() < stop_at:
        value = read()
        if done(value):
            return value
        time.sleep(every_s)
    raise AssertionError(f"{label}: still not there after {limit_s}s (last read {value!r})")


def _latest_amazon_linux_image(ec2) -> str:
    found = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert found, "DescribeImages found no available Amazon-owned al2023 x86_64 image in the region"
    return max(found, key=lambda image: image["CreationDate"])["ImageId"]


def _subnet_offering(ec2, net, instance_type: str) -> str:
    """The run network's subnet in the first of its zones where instance_type is offered."""
    offered = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}],
    )["InstanceTypeOfferings"]
    zones = {o["Location"] for o in offered}
    usable = [zone for zone in net.availability_zones if zone in zones]
    assert usable, f"{instance_type!r} is offered in none of the run network's zones {net.availability_zones!r}"
    return net.subnets[usable[0]]


def _instance(ec2, instance_id):
    """The DescribeInstances record of instance_id, or None while it is not (or no longer) listed."""
    try:
        reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return None
    for reservation in reservations:
        for record in reservation.get("Instances", []):
            return record
    return None


def _instance_state(ec2, instance_id) -> str:
    record = _instance(ec2, instance_id)
    return "<gone>" if record is None else record["State"]["Name"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An instant on-demand CreateFleet of capacity 1 launches one instance of the override's type
    (not the template's), with no errors, no InstanceLifecycle and the aws:ec2:fleet-id tag;
    DeleteFleets with TerminateInstances moves it active to deleted_terminating and the instance ends."""
    ec2 = ctx.client("ec2")
    net = ctx.network()

    image_id = _latest_amazon_linux_image(ec2)
    subnet_id = _subnet_offering(ec2, net, _OVERRIDE_TYPE)

    template_name = ctx.unique_name("sim2real-fleet-lt-")
    template_id = ec2.create_launch_template(
        LaunchTemplateName=template_name,
        LaunchTemplateData={
            "ImageId": image_id,
            "InstanceType": _TEMPLATE_TYPE,
            "SecurityGroupIds": [net.security_group_id],
        },
        TagSpecifications=[
            {"ResourceType": "launch-template", "Tags": [{"Key": "Name", "Value": template_name}]}
        ],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_undo_template(ec2, template_id))

    response = ec2.create_fleet(
        LaunchTemplateConfigs=[
            {
                "LaunchTemplateSpecification": {"LaunchTemplateId": template_id, "Version": "$Latest"},
                "Overrides": [{"SubnetId": subnet_id, "InstanceType": _OVERRIDE_TYPE}],
            }
        ],
        TargetCapacitySpecification={"TotalTargetCapacity": 1, "DefaultTargetCapacityType": "on-demand"},
        Type="instant",
    )
    fleet_id = response["FleetId"]
    cleanup = _FleetCleanup(ec2, fleet_id)
    ctx.on_cleanup(cleanup)

    entries = response.get("Instances", [])
    if len(entries) == 1 and len(entries[0].get("InstanceIds", [])) == 1:
        cleanup.instance_id = entries[0]["InstanceIds"][0]
    assert fleet_id.startswith("fleet-"), f"FleetId should have the fleet- prefix; it is {fleet_id!r}"
    assert response.get("Errors") == [], f"Errors of a fully launched instant fleet: {response.get('Errors')!r}"
    assert cleanup.instance_id is not None, (
        f"an instant fleet of capacity 1 should name one launch with one instance; Instances={entries!r}"
    )
    instance_id = cleanup.instance_id
    assert entries[0].get("InstanceType") == _OVERRIDE_TYPE, (
        f"launched type {entries[0].get('InstanceType')!r}; the override asks for {_OVERRIDE_TYPE!r} "
        f"over the template's {_TEMPLATE_TYPE!r}"
    )

    record = _poll(
        lambda: _instance(ec2, instance_id),
        lambda value: value is not None,
        limit_s=180.0, every_s=5.0,
        label=f"DescribeInstances listing the fleet's instance {instance_id}",
    )
    assert "InstanceLifecycle" not in record, (
        f"on-demand capacity should carry no InstanceLifecycle, got {record.get('InstanceLifecycle')!r}"
    )
    labels = {t["Key"]: t["Value"] for t in record.get("Tags", [])}
    assert labels.get("aws:ec2:fleet-id") == fleet_id, (
        f"the instance should carry aws:ec2:fleet-id={fleet_id!r}; its tags are {labels!r}"
    )

    outcome = ec2.delete_fleets(FleetIds=[fleet_id], TerminateInstances=True)
    cleanup.deleted = True
    assert outcome.get("UnsuccessfulFleetDeletions") == [], (
        f"DeleteFleets reported failures: {outcome.get('UnsuccessfulFleetDeletions')!r}"
    )
    states = [
        (d["FleetId"], d["PreviousFleetState"], d["CurrentFleetState"])
        for d in outcome["SuccessfulFleetDeletions"]
    ]
    assert states == [(fleet_id, "active", "deleted_terminating")], (
        f"DeleteFleets should move the fleet active -> deleted_terminating, got {states!r}"
    )

    listed = _poll(
        lambda: ec2.describe_fleets(FleetIds=[fleet_id])["Fleets"],
        lambda fleets: len(fleets) == 1 and fleets[0]["FleetState"] != "active",
        limit_s=60.0, every_s=3.0,
        label=f"DescribeFleets showing {fleet_id} past 'active'",
    )
    assert listed[0]["FleetState"] == "deleted_terminating", (
        f"DescribeFleets should report deleted_terminating, got {listed[0]['FleetState']!r}"
    )

    _poll(
        lambda: _instance_state(ec2, instance_id),
        lambda state: state in ("terminated", "<gone>"),
        limit_s=600.0, every_s=5.0,
        label=f"instance {instance_id} ending after DeleteFleets with TerminateInstances",
    )


def _undo_template(ec2, template_id: str):
    def undo() -> None:
        try:
            ec2.delete_launch_template(LaunchTemplateId=template_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidLaunchTemplateId.NotFound":
                raise

    return undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
