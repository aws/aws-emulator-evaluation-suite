"""describe-images-scan-result-severity-filter-excludes-an-unscanned-image."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-images-scan-result-severity-filter-excludes-an-unscanned-image"
GROUP = "images"
SERVICES = ["ec2"]

_SEVERITIES = ["informational", "low", "medium", "high", "critical"]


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


def _until(read, done, what, *, budget_s=300.0):
    """Poll ``read()`` until ``done(answer)``; raise quoting the last answer otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} within {budget_s} s; last read {got!r}")
        time.sleep(2)


def _delete_snapshot(ec2, snapshot_id):
    """Delete the snapshot, waiting while the just-deregistered image still holds it."""
    for attempt in range(8):
        try:
            ec2.delete_snapshot(SnapshotId=snapshot_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSnapshot.NotFound":
                return
            if code != "InvalidSnapshot.InUse" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 20))


def _shaped(value, prefix, what):
    """Assert ``value`` is ``<prefix>-`` and 17 lowercase hex digits; return it."""
    assert re.fullmatch(prefix + r"-[0-9a-f]{17}", value), (
        f"{what} returned an id of length {len(value)} not shaped {prefix}-<17 hex>"
    )
    return value


def _refusal(call):
    """(code, message) of the ClientError ``call()`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused, but it returned {answer!r}")


def _own_ids(ec2, filters):
    images = ec2.describe_images(Owners=["self"], Filters=filters)["Images"]
    return sorted(i["ImageId"] for i in images)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The scan-result.highest-finding-severity-label filter is applied to DescribeImages: an image
    with no scan results matches none of its severity values, though its id and tag match it,
    while a misspelt filter name is refused.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ami-scanning.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-scanfilter-")

    def marker(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name}]}]

    zone = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )
    assert zone, "DescribeAvailabilityZones listed no available availability zone"

    volume_id = ec2.create_volume(
        AvailabilityZone=zone[0], Size=1, VolumeType="gp3", TagSpecifications=marker("volume")
    )["VolumeId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_volume(VolumeId=volume_id), "InvalidVolume.NotFound"
    ))
    _shaped(volume_id, "vol", "CreateVolume")
    _until(lambda: ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]["State"],
           lambda s: s == "available", "the volume did not become available")

    snapshot_id = ec2.create_snapshot(
        VolumeId=volume_id, Description=name, TagSpecifications=marker("snapshot")
    )["SnapshotId"]
    ctx.on_cleanup(lambda: _delete_snapshot(ec2, snapshot_id))
    _shaped(snapshot_id, "snap", "CreateSnapshot")
    _until(lambda: ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"],
           lambda s: s == "completed", "the snapshot did not complete")

    image_id = ec2.register_image(
        Name=name,
        Architecture="x86_64",
        RootDeviceName="/dev/xvda",
        VirtualizationType="hvm",
        EnaSupport=True,
        BlockDeviceMappings=[
            {"DeviceName": "/dev/xvda",
             "Ebs": {"SnapshotId": snapshot_id, "DeleteOnTermination": True}}
        ],
        TagSpecifications=marker("image"),
    )["ImageId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.deregister_image(ImageId=image_id), "InvalidAMIID.NotFound"
    ))
    _shaped(image_id, "ami", "RegisterImage")

    by_id = [{"Name": "image-id", "Values": [image_id]}]
    image = _until(lambda: ec2.describe_images(Owners=["self"], Filters=by_id)["Images"],
                   lambda rows: len(rows) == 1 and rows[0]["State"] == "available",
                   "the registered image was not listed as available")[0]
    assert "ScanResults" not in image, f"an image never scanned carries scan results: {image!r}"

    tagged = _own_ids(ec2, [{"Name": "tag:sim2real", "Values": [name]}])
    assert tagged == [image_id], f"the tag filter selected {len(tagged)} images, expected only its own"

    for label in _SEVERITIES:
        hits = _own_ids(ec2, by_id + [
            {"Name": "scan-result.highest-finding-severity-label", "Values": [label]}
        ])
        assert hits == [], (
            f"severity label {label!r} matched {len(hits)} image(s), though the image has no scan"
        )
    any_label = _own_ids(ec2, [
        {"Name": "tag:sim2real", "Values": [name]},
        {"Name": "scan-result.highest-finding-severity-label", "Values": _SEVERITIES},
    ])
    assert any_label == [], f"all five severity labels together matched {len(any_label)} image(s)"

    misnamed = "scan-result.highest-finding-severity-labels"
    code, message = _refusal(lambda: ec2.describe_images(
        Owners=["self"], Filters=by_id + [{"Name": misnamed, "Values": ["high"]}]
    ))
    assert (code, message) == ("InvalidParameterValue", f"The filter '{misnamed}' is invalid"), (
        f"a misspelt scan-result filter name was answered {code!r}: {message!r}, expected it "
        f"refused while the documented name is applied"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
