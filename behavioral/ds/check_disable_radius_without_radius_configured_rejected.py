"""disable-radius-without-radius-configured-rejected."""
from __future__ import annotations

import itertools
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disable-radius-without-radius-configured-rejected"
GROUP = "radius"
SERVICES = ["ds"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
# A well-formed directory id this account never created.
_ABSENT_DIRECTORY = "d-0000000000"
# The refusal CreateMicrosoftAD returns for a zone Directory Service cannot place a controller in.
_ZONE_REFUSAL = "Failed to locate Availability Zone"


def _refusal(fn):
    """(code, message, request id) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        meta = exc.response.get("ResponseMetadata") or {}
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message"), meta.get("RequestId")
    raise AssertionError(f"the call was expected to be refused, but it returned {answer!r}")


def _backoff_poll(read, done, *, budget_s, what):
    """Read until ``done(value)``, backing off from 2 s to 60 s; raise once ``budget_s`` is spent."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


def _retry_dependency(delete):
    """Run ``delete`` until it stops answering DependencyViolation, at most 10 times."""
    pause = 2.0
    for attempt in range(10):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


def _private_network(ctx, ec2):
    """A VPC of the check's own with one private subnet per available zone and no gateway."""
    zones = sorted(
        (z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"])
    )
    assert len(zones) >= 2, f"a directory needs two zones; the region offers {zones!r}"
    vpc_name = ctx.unique_name("sim2real-radius-vpc-")
    vpc_id = ec2.create_vpc(
        CidrBlock="10.61.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _TAG + [{"Key": "Name", "Value": vpc_name}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc_id: _retry_dependency(lambda: ec2.delete_vpc(VpcId=v)))
    subnets = []
    for i, zone in enumerate(zones[:4]):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=f"10.61.{i}.0/24", AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet",
                                "Tags": _TAG + [{"Key": "Name", "Value": f"{vpc_name}-{i}"}]}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(
            lambda s=subnet_id: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=s))
        )
        subnets.append(subnet_id)
    return vpc_id, subnets


def _stage(ds, directory_id):
    try:
        found = ds.describe_directories(DirectoryIds=[directory_id])["DirectoryDescriptions"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "EntityDoesNotExistException":
            return "Gone"
        raise
    return found[0]["Stage"] if found else "Gone"


def _settling_stage(ds, directory_id):
    """The directory's stage while it provisions; a failed or vanished directory raises at once."""
    stage = _stage(ds, directory_id)
    assert stage != "Failed", f"directory {directory_id} reached stage 'Failed' instead of 'Active'"
    assert stage != "Gone", f"directory {directory_id} disappeared before it became 'Active'"
    return stage


def _delete_directory(ds, directory_id, budget_s=1500.0):
    """Delete the directory once it has left its creating stages, then wait until it is gone."""
    _backoff_poll(lambda: _stage(ds, directory_id),
                  lambda s: s not in ("Requested", "Creating", "Created"),
                  budget_s=budget_s, what=f"directory {directory_id} leaving its creating stages")
    try:
        ds.delete_directory(DirectoryId=directory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityDoesNotExistException":
            raise
    _backoff_poll(lambda: _stage(ds, directory_id), lambda s: s in ("Gone", "Deleted"),
                  budget_s=budget_s, what=f"directory {directory_id} deleted")


def _create_directory(ctx, ds, vpc_id, subnets):
    """Create a Standard Microsoft AD in the first zone pair Directory Service can place it in."""
    name = f"{ctx.unique_name('radius-')}.example.com"
    password = f"Pw{secrets.token_hex(8)}#Q7z"
    for pair in itertools.combinations(subnets, 2):
        try:
            directory_id = ds.create_microsoft_ad(
                Name=name, Password=password, Edition="Standard",
                Description="sim2real directory without RADIUS",
                VpcSettings={"VpcId": vpc_id, "SubnetIds": list(pair)}, Tags=_TAG,
            )["DirectoryId"]
        except ClientError as exc:
            if _ZONE_REFUSAL not in (exc.response["Error"].get("Message") or ""):
                raise
            continue
        ctx.on_cleanup(lambda d=directory_id: _delete_directory(ds, d))
        assert re.fullmatch(r"d-[0-9a-f]{10}", directory_id), (
            f"CreateMicrosoftAD returned DirectoryId {directory_id!r}, not d- and 10 hex digits"
        )
        return directory_id
    raise AssertionError(f"CreateMicrosoftAD refused every zone pair of subnets {subnets!r}")


def _directory(ds, directory_id):
    return ds.describe_directories(DirectoryIds=[directory_id])["DirectoryDescriptions"][0]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DisableRadius on an Active Microsoft AD that never had RADIUS configured is refused, the
    directory still reports no RADIUS settings and stays Active, and the same call names a
    directory the account does not own with a different refusal.

    Reference: https://docs.aws.amazon.com/directoryservice/latest/devguide/API_DisableRadius.html
    Reference: https://docs.aws.amazon.com/directoryservice/latest/admin-guide/ms_ad_mfa.html
    """
    ec2 = ctx.client("ec2")
    ds = ctx.client("ds")
    vpc_id, subnets = _private_network(ctx, ec2)
    directory_id = _create_directory(ctx, ds, vpc_id, subnets)

    # Provisioning a Microsoft AD takes 20 to 45 minutes on AWS, so this check runs past the
    # emulator time cap; the wait is the directory's own provisioning, not a graded period.
    budget = max(600.0, (ctx.time_left() or 3600.0) - 300.0)
    _backoff_poll(lambda: _settling_stage(ds, directory_id), lambda s: s == "Active",
                  budget_s=budget, what=f"directory {directory_id} Active")

    before = _directory(ds, directory_id)
    assert "RadiusSettings" not in before and "RadiusStatus" not in before, (
        f"a new directory reports RADIUS state: settings {before.get('RadiusSettings')!r}, "
        f"status {before.get('RadiusStatus')!r}"
    )

    code, message, request_id = _refusal(lambda: ds.disable_radius(DirectoryId=directory_id))
    assert (code, message) == (
        "ClientException",
        f"Cannot disable as radius is not enabled for directory {directory_id}. "
        f": RequestId: {request_id}",
    ), f"DisableRadius on the directory without RADIUS answered {code!r} {message!r}"

    after = _directory(ds, directory_id)
    assert after["Stage"] == "Active", f"after the refusal the directory is {after['Stage']!r}"
    assert "RadiusSettings" not in after and "RadiusStatus" not in after, (
        f"the refused DisableRadius left RADIUS state: settings {after.get('RadiusSettings')!r}, "
        f"status {after.get('RadiusStatus')!r}"
    )

    absent_code, absent_message, absent_request = _refusal(
        lambda: ds.disable_radius(DirectoryId=_ABSENT_DIRECTORY)
    )
    assert (absent_code, absent_message) == (
        "EntityDoesNotExistException",
        f"Directory: '{_ABSENT_DIRECTORY}' does not exist. : RequestId: {absent_request}",
    ), f"DisableRadius on a directory never created answered {absent_code!r} {absent_message!r}"

    # Control: the directory itself accepts a mutation, so the refusal is about RADIUS alone.
    marker = ctx.unique_name("radius-off-")
    ds.add_tags_to_resource(ResourceId=directory_id, Tags=[{"Key": marker, "Value": "control"}])
    ctx.on_cleanup(lambda: ds.remove_tags_from_resource(ResourceId=directory_id, TagKeys=[marker]))
    held = {t["Key"]: t["Value"] for t in ds.list_tags_for_resource(ResourceId=directory_id)["Tags"]}
    assert held.get(marker) == "control", f"the control tag reads back as {held.get(marker)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
