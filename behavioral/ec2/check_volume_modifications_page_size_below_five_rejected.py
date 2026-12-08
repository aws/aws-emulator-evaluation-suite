"""volume-modifications-page-size-below-five-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "volume-modifications-page-size-below-five-rejected"
GROUP = "pagination"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it answered {result!r}")


def _poll(ctx, ready, what: str) -> None:
    """Poll ``ready()`` until it holds, within the check's remaining time."""
    deadline = time.monotonic() + max(30.0, ctx.time_left() - 60)
    while True:
        if ready():
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}")
        time.sleep(2)


def _listed(ec2, scope, page_size: int) -> set[str]:
    out = ec2.describe_volumes_modifications(Filters=scope, MaxResults=page_size)
    return {m["VolumeId"] for m in out["VolumesModifications"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeVolumesModifications refuses MaxResults=4 with InvalidParameterValue while the same
    listing of an own modified volume at MaxResults=5, before and after, returns that volume.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeVolumesModifications.html
    """
    ec2 = ctx.client("ec2")
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z.get("ZoneType", "availability-zone") == "availability-zone"
    )
    assert zones, "the region reports no available Availability Zone"

    vol = ec2.create_volume(
        AvailabilityZone=zones[0], Size=1, VolumeType="gp3",
        TagSpecifications=[{"ResourceType": "volume", "Tags": [
            {"Key": "sim2real", "Value": ctx.unique_name("sim2real-behav-volmin-")}]}],
    )
    vid = vol["VolumeId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_volume(VolumeId=vid), "InvalidVolume.NotFound"))
    assert vid.startswith("vol-") and len(vid) == 21, f"CreateVolume returned id {vid!r}"

    _poll(ctx, lambda: ec2.describe_volumes(VolumeIds=[vid])["Volumes"][0]["State"] == "available",
          f"volume {vid} to become available")
    ec2.modify_volume(VolumeId=vid, Size=2)

    scope = [{"Name": "volume-id", "Values": [vid]}]
    _poll(ctx, lambda: vid in _listed(ec2, scope, 5),
          f"the modification of {vid} to be listed at MaxResults=5")

    got = _refusal(lambda: ec2.describe_volumes_modifications(Filters=scope, MaxResults=4))
    assert got == (
        "InvalidParameterValue",
        "Value ( 4 ) for parameter MaxResults is invalid. Expecting a value greater than 5.",
    ), f"MaxResults=4 was refused with {got!r}"

    after = _listed(ec2, scope, 5)
    assert after == {vid}, f"MaxResults=5 after the refusal listed {sorted(after)!r}, not {vid}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
