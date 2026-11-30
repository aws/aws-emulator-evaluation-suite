"""vscan-describe-volumes-encrypted-and-size-filters-select-by-stored-attributes."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vscan-describe-volumes-encrypted-and-size-filters-select-by-stored-attributes"
GROUP = "ebs-volume"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeVolumes' server-side `encrypted` and `size` filters select volumes by their stored Encrypted
    and Size, so an unencrypted-volume scan that filters in the request finds exactly the volumes whose
    own description says Encrypted=false, and nothing else.
    """
    ec2 = ctx.client("ec2")
    az = _usable_az(ec2)
    plain = _volume(ctx, ec2, az, size=8, encrypted=False)
    sealed = _volume(ctx, ec2, az, size=9, encrypted=True)
    mine = [plain, sealed]
    desc = {v["VolumeId"]: v for v in ec2.describe_volumes(VolumeIds=mine)["Volumes"]}
    assert sorted(desc) == sorted(mine), f"DescribeVolumes(VolumeIds=...) returned {sorted(desc)!r}"
    assert (desc[plain]["Size"], desc[sealed]["Size"]) == (8, 9), (
        f"the volumes describe sizes {(desc[plain]['Size'], desc[sealed]['Size'])!r}, created as (8, 9)"
    )
    assert desc[sealed]["Encrypted"] is True, f"a volume created Encrypted=True reads {desc[sealed]['Encrypted']!r}"
    # The unencrypted request may be overridden by the region's encryption-by-default; the filter is
    # graded against what the volume itself reports, never against that setting.
    encrypted = {vid for vid, v in desc.items() if v["Encrypted"]}

    def select(name, value):
        return sorted(v["VolumeId"] for v in ec2.describe_volumes(Filters=[
            {"Name": "volume-id", "Values": mine}, {"Name": name, "Values": [value]}])["Volumes"])

    assert select("encrypted", "true") == sorted(encrypted), (
        f"encrypted=true must select {sorted(encrypted)!r}, got {select('encrypted', 'true')!r}"
    )
    assert select("encrypted", "false") == sorted(set(mine) - encrypted), (
        f"encrypted=false must select {sorted(set(mine) - encrypted)!r}, got {select('encrypted', 'false')!r}"
    )
    assert select("size", "8") == [plain], f"size=8 must select only {plain}, got {select('size', '8')!r}"
    assert select("size", "9") == [sealed], f"size=9 must select only {sealed}, got {select('size', '9')!r}"
    assert select("size", "10") == [], f"size=10 must select neither volume, got {select('size', '10')!r}"


def _usable_az(ec2) -> str:
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "no available AZ in this region"
    return zones[0]


def _teardown(undo, *, gone=(), busy=(), budget_s=300.0):
    """A cleanup running undo(): not-found means gone, a transient state is retried, the rest raise."""

    def run_undo() -> None:
        deadline = time.monotonic() + budget_s
        while True:
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in gone:
                    return
                if code in busy and time.monotonic() < deadline:
                    time.sleep(5)
                    continue
                raise

    return run_undo


def _volume(ctx, ec2, az: str, *, size: int, encrypted: bool) -> str:
    """A tagged gp2 volume, its delete registered at once, polled to available."""
    vid = ec2.create_volume(
        AvailabilityZone=az, Size=size, VolumeType="gp2", Encrypted=encrypted,
        TagSpecifications=[{"ResourceType": "volume", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["VolumeId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_volume(VolumeId=vid), gone=("InvalidVolume.NotFound",),
                             busy=("IncorrectState", "VolumeInUse")))
    deadline = time.monotonic() + 120
    while True:
        state = ec2.describe_volumes(VolumeIds=[vid])["Volumes"][0]["State"]
        if state == "available":
            return vid
        assert time.monotonic() < deadline, f"volume {vid} still {state!r} after 120s"
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
