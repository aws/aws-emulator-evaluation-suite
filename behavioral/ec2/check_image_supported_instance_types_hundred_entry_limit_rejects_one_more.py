"""image-supported-instance-types-hundred-entry-limit-rejects-one-more."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "image-supported-instance-types-hundred-entry-limit-rejects-one-more"
GROUP = "limits"
SERVICES = ["ec2"]

_LIST_MAX = 100


def _tagged(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": CHECK}]}]


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_snapshot(ec2, snapshot_id: str) -> None:
    """Delete the snapshot, waiting out the brief hold a just-deregistered image keeps on it."""
    delay = 1.0
    for _ in range(8):
        try:
            ec2.delete_snapshot(SnapshotId=snapshot_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSnapshot.NotFound":
                return
            if code != "InvalidSnapshot.InUse":
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    ec2.delete_snapshot(SnapshotId=snapshot_id)


def _wait_for(read, done, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {last!r}")
        time.sleep(2)


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 120.0))


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _spec_types(ec2, image_id: str) -> list[str]:
    image = ec2.describe_images(ImageIds=[image_id])["Images"][0]
    spec = image.get("InstanceTypeSpecification") or {}
    return [e["InstanceType"] for e in spec.get("SupportedInstanceTypes", [])]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An AMI's SupportedInstanceTypes list takes exactly 100 entries; 101 is refused and the
    stored 100-entry specification is left as it was, as DescribeImages reads it back.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-behav-itspec-")

    zones = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
    assert zones, "the region reports no available Availability Zone"
    zone = sorted(z["ZoneName"] for z in zones)[0]

    volume_id = ec2.create_volume(AvailabilityZone=zone, Size=1, VolumeType="gp3",
                                  TagSpecifications=_tagged("volume", name))["VolumeId"]
    ctx.on_cleanup(_teardown(lambda v=volume_id: ec2.delete_volume(VolumeId=v),
                             "InvalidVolume.NotFound"))
    _wait_for(lambda: ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]["State"],
              lambda s: s == "available", "volume available", _cap(ctx, 180))

    snapshot_id = ec2.create_snapshot(VolumeId=volume_id,
                                      TagSpecifications=_tagged("snapshot", name))["SnapshotId"]
    ctx.on_cleanup(lambda s=snapshot_id: _delete_snapshot(ec2, s))
    _wait_for(lambda: ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"],
              lambda s: s == "completed", "snapshot completed", _cap(ctx, 900))

    image_id = ec2.register_image(
        Name=name, Architecture="x86_64", RootDeviceName="/dev/xvda",
        VirtualizationType="hvm", EnaSupport=True,
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda",
                              "Ebs": {"SnapshotId": snapshot_id, "DeleteOnTermination": True}}],
        TagSpecifications=_tagged("image", name),
    )["ImageId"]
    ctx.on_cleanup(_teardown(lambda i=image_id: ec2.deregister_image(ImageId=i),
                             "InvalidAMIID.NotFound", "InvalidAMIID.Unavailable"))
    _wait_for(lambda: ec2.describe_images(ImageIds=[image_id])["Images"][0]["State"],
              lambda s: s == "available", "image available", _cap(ctx, 300))

    at_limit = [f"x{n}.large" for n in range(_LIST_MAX)]
    accepted = ec2.replace_image_instance_type_specification(
        ImageId=image_id, InstanceTypeSpecification={"SupportedInstanceTypes": at_limit})
    assert accepted["ReturnValue"] is True, f"100 entries not accepted: {accepted!r}"
    stored = _wait_for(lambda: _spec_types(ec2, image_id), lambda t: len(t) == _LIST_MAX,
                       "100-entry specification readable", _cap(ctx, 120))
    assert sorted(stored) == sorted(at_limit), f"stored list differs from sent: {stored!r}"

    over = at_limit + [f"x{_LIST_MAX}.large"]
    code, message = _refusal(lambda: ec2.replace_image_instance_type_specification(
        ImageId=image_id, InstanceTypeSpecification={"SupportedInstanceTypes": over}))
    assert code == "InvalidParameter", f"101 entries: expected InvalidParameter, got {code!r}"
    expected = ("The number of instance types exceeds the maximum limit. "
                f"You can specify up to {_LIST_MAX} instance types in a single request.")
    assert message == expected, f"101 entries: unexpected message {message!r}"
    after_refusal = _spec_types(ec2, image_id)
    assert sorted(after_refusal) == sorted(at_limit), (
        f"refused request changed the stored specification: {after_refusal!r}")

    # The 101st entry is acceptable on its own: swapping it in for one entry keeps 100 and succeeds.
    swapped = over[1:]
    resent = ec2.replace_image_instance_type_specification(
        ImageId=image_id, InstanceTypeSpecification={"SupportedInstanceTypes": swapped})
    assert resent["ReturnValue"] is True, f"swapped 100 entries not accepted: {resent!r}"
    final = _wait_for(lambda: _spec_types(ec2, image_id), lambda t: over[-1] in t,
                      "swapped specification readable", _cap(ctx, 120))
    assert sorted(final) == sorted(swapped), f"stored list differs from swapped list: {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
