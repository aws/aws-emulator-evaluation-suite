"""ds-data-group-membership-refuses-duplicate-adds-and-reused-tokens."""
from __future__ import annotations

import re
import secrets
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ds-data-group-membership-refuses-duplicate-adds-and-reused-tokens"
GROUP = "directory-data-rejected"
SERVICES = ["ds"]

# Zone IDs in which Directory Service places no domain controller.
_NO_DC_ZONE_IDS = {"usw2-az4", "use1-az3", "use1-az5", "cac1-az4"}
_CREATE_DONE = {"Active", "Inoperable", "Impaired", "Failed", "Deleted"}


def _bounded(seconds: float, ctx) -> float:
    """``seconds``, cut to what the runner leaves the check, less a margin for teardown."""
    left = ctx.time_left()
    return seconds if left is None else max(1.0, min(seconds, left - 60.0))


def _wait_for(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)``; back off from 2 s to 60 s between reads."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(60.0, pause * 2)


def _refusal(fn) -> dict:
    """The error ``fn()`` raises, with the modelled top-level members; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        out = {k: v for k, v in exc.response.items() if k not in ("Error", "ResponseMetadata")}
        out.update(exc.response["Error"])
        out["HTTPStatusCode"] = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return out
    result.pop("ResponseMetadata", None)
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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


def _delete_vpc(ec2, vpc_id: str) -> None:
    """Delete the VPC once the directory's controller security group has left it."""
    pause = 2.0
    for attempt in range(8):
        try:
            ec2.delete_vpc(VpcId=vpc_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpcID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(60.0, pause * 2)


def _delete_directory(ds, directory_id: str, budget_s: float) -> None:
    """Delete the directory and wait until it is gone, so its network interfaces leave the VPC."""
    pause = 2.0
    for attempt in range(8):
        try:
            ds.delete_directory(DirectoryId=directory_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "EntityDoesNotExistException":
                return
            # The directory refuses a delete while an update it is applying runs.
            if code != "ClientException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(60.0, pause * 2)

    def stage():
        try:
            found = ds.describe_directories(DirectoryIds=[directory_id])["DirectoryDescriptions"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "EntityDoesNotExistException":
                return "Deleted"
            raise
        return found[0]["Stage"] if found else "Deleted"

    _wait_for(stage, lambda s: s == "Deleted", budget_s=budget_s, what="directory deletion")


def _network(ctx, ec2) -> tuple[str, list[str]]:
    """A VPC with one subnet in each of two zones that can hold a domain controller."""
    tag = [{"Key": "sim2real", "Value": CHECK}]
    zones = sorted(
        (z for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}],
        )["AvailabilityZones"] if z["ZoneId"] not in _NO_DC_ZONE_IDS),
        key=lambda z: z["ZoneName"],
    )
    assert len(zones) >= 2, f"two zones are needed for the controllers, found {zones!r}"
    name = ctx.unique_name("sim2real-dsnet-")
    vpc_id = ec2.create_vpc(
        CidrBlock="10.61.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc",
                            "Tags": [*tag, {"Key": "Name", "Value": name}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_vpc(ec2, vpc_id))
    subnets = []
    for index, zone in enumerate(zones[:2]):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=f"10.61.{index + 8}.0/24", AvailabilityZoneId=zone["ZoneId"],
            TagSpecifications=[{"ResourceType": "subnet",
                                "Tags": [*tag, {"Key": "Name", "Value": name}]}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        subnets.append(subnet_id)
    return vpc_id, subnets


def _members(dsdata, directory_id: str, group: str) -> list[str]:
    names, token = [], None
    while True:
        page = dsdata.list_group_members(
            DirectoryId=directory_id, SAMAccountName=group, **({"NextToken": token} if token else {}))
        names += [m["SAMAccountName"] for m in page.get("Members", [])]
        token = page.get("NextToken")
        if not token:
            return names


def _groups_of(dsdata, directory_id: str, member: str) -> list[str]:
    names, token = [], None
    while True:
        page = dsdata.list_groups_for_member(
            DirectoryId=directory_id, SAMAccountName=member, **({"NextToken": token} if token else {}))
        names += [g["SAMAccountName"] for g in page.get("Groups", [])]
        token = page.get("NextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Managed AD group refuses a second add of its member with ConflictException and a remove
    token reused for another member; a replayed token answers as it first did, and membership read
    after a later add shows it did not re-run its call.
    """
    ec2 = ctx.client("ec2")
    ds = ctx.client("ds")
    dsdata = ctx.client("ds-data")

    vpc_id, subnets = _network(ctx, ec2)
    fqdn = f"{ctx.unique_name('sim2real-')}.example.com"
    # Generated per run: three character classes, as Managed AD requires.
    password = f"Qx#{secrets.token_hex(10)}7"
    directory_id = ds.create_microsoft_ad(
        Name=fqdn, ShortName="ORCHARD", Password=password, Edition="Standard",
        Description=f"sim2real {CHECK}",
        VpcSettings={"VpcId": vpc_id, "SubnetIds": subnets},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["DirectoryId"]
    assert re.fullmatch(r"d-[0-9a-f]{10}", directory_id), (
        f"CreateMicrosoftAD returned a DirectoryId of {len(directory_id)} characters not shaped "
        "d- and ten hex digits"
    )
    ctx.on_cleanup(lambda: _delete_directory(ds, directory_id, _bounded(1500.0, ctx)))

    def describe():
        return ds.describe_directories(DirectoryIds=[directory_id])["DirectoryDescriptions"][0]

    desc = _wait_for(describe, lambda d: d["Stage"] in _CREATE_DONE,
                     budget_s=_bounded(3000.0, ctx), what="directory creation")
    assert desc["Stage"] == "Active", (
        f"the directory ended creation in {desc['Stage']!r} ({desc.get('StageReason')!r})"
    )

    pause = 2.0
    for attempt in range(8):
        try:
            ds.enable_directory_data_access(DirectoryId=directory_id)
            break
        except ClientError as exc:
            # A directory that has just become Active may still be applying an update.
            if exc.response["Error"]["Code"] != "ClientException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(60.0, pause * 2)
    status = _wait_for(
        lambda: ds.describe_directory_data_access(DirectoryId=directory_id)["DataAccessStatus"],
        lambda s: s not in ("Enabling",), budget_s=_bounded(900.0, ctx), what="data access",
    )
    assert status == "Enabled", f"DataAccessStatus settled at {status!r}, expected 'Enabled'"

    alder, birch, cedar, group = "alder", "birch", "cedar", "orchardcrew"
    pause = 2.0
    for attempt in range(10):
        try:
            dsdata.create_user(DirectoryId=directory_id, SAMAccountName=alder,
                               GivenName="Jane", Surname="Doe")
            break
        except ClientError as exc:
            # The data plane may answer DATA_DISABLED briefly after the status reads Enabled.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(30.0, pause * 2)
    ctx.on_cleanup(_teardown(lambda: dsdata.delete_user(DirectoryId=directory_id,
                                                        SAMAccountName=alder),
                             "ResourceNotFoundException"))
    dsdata.create_user(DirectoryId=directory_id, SAMAccountName=birch,
                       GivenName="John", Surname="Doe")
    ctx.on_cleanup(_teardown(lambda: dsdata.delete_user(DirectoryId=directory_id,
                                                        SAMAccountName=birch),
                             "ResourceNotFoundException"))
    dsdata.create_user(DirectoryId=directory_id, SAMAccountName=cedar,
                       GivenName="Mary", Surname="Major")
    ctx.on_cleanup(_teardown(lambda: dsdata.delete_user(DirectoryId=directory_id,
                                                        SAMAccountName=cedar),
                             "ResourceNotFoundException"))
    dsdata.create_group(DirectoryId=directory_id, SAMAccountName=group)
    ctx.on_cleanup(_teardown(lambda: dsdata.delete_group(DirectoryId=directory_id,
                                                         SAMAccountName=group),
                             "ResourceNotFoundException"))

    def members():
        return sorted(_members(dsdata, directory_id, group))

    def settled(expected):
        return _wait_for(members, lambda m: m == expected, budget_s=_bounded(60.0, ctx),
                         what=f"members of {group}")

    # Positive control: the first add lands.
    dsdata.add_group_member(DirectoryId=directory_id, GroupName=group, MemberName=alder)
    assert settled([alder]) == [alder], "the first add must make alder the only member"

    # The message names the directory between a fixed prefix and suffix.
    dup_head, dup_tail = "Member already exists in directory ", " group."
    for name in (alder, alder.upper()):
        refused = _refusal(lambda n=name: dsdata.add_group_member(
            DirectoryId=directory_id, GroupName=group, MemberName=n))
        assert refused["Code"] == "ConflictException", (
            f"adding {name!r}, already a member, gave {refused!r}"
        )
        assert refused["HTTPStatusCode"] == 409, f"the duplicate add answered {refused!r}"
        message = refused["Message"]
        assert message.startswith(dup_head) and message.endswith(dup_tail), (
            f"the duplicate add of {name!r} said {message!r}, expected "
            f"{dup_head!r} + the directory id + {dup_tail!r}"
        )

    # A token replayed with the request it first carried succeeds again, even though the
    # membership it made now exists.
    # Settling on exactly two members, after a later add, bounds the refused duplicates' absence.
    add_token = str(uuid.uuid4())
    first_add = dsdata.add_group_member(DirectoryId=directory_id, GroupName=group,
                                        MemberName=birch, ClientToken=add_token)
    first_add.pop("ResponseMetadata")
    assert settled([alder, birch]) == [alder, birch], (
        "after refused duplicates and a tokened add the group must list exactly alder and birch"
    )
    replay = dsdata.add_group_member(DirectoryId=directory_id, GroupName=group, MemberName=birch,
                                     ClientToken=add_token)
    replay.pop("ResponseMetadata")
    assert replay == first_add, f"the replayed add answered {replay!r}, first {first_add!r}"

    reused = ("Client token was used in a previous request to this API with different request "
              "data. Please use a different client token value.")
    remove_token = str(uuid.uuid4())
    first_remove = dsdata.remove_group_member(DirectoryId=directory_id, GroupName=group,
                                              MemberName=birch, ClientToken=remove_token)
    first_remove.pop("ResponseMetadata")
    assert settled([alder]) == [alder], "the tokened remove must take birch out of the group"
    refused = _refusal(lambda: dsdata.remove_group_member(
        DirectoryId=directory_id, GroupName=group, MemberName=alder, ClientToken=remove_token))
    assert refused["Code"] == "ConflictException", (
        f"a remove token reused for another member gave {refused!r}"
    )
    assert refused["HTTPStatusCode"] == 409, f"the reused remove token answered {refused!r}"
    assert refused["Message"] == reused, (
        f"the reused remove token said {refused['Message']!r}, expected {reused!r}"
    )
    alder_groups = _groups_of(dsdata, directory_id, alder)
    assert group in alder_groups, (
        f"the refused remove must leave alder in {group!r}; alder is in {alder_groups!r}"
    )
    replay = dsdata.remove_group_member(DirectoryId=directory_id, GroupName=group,
                                        MemberName=birch, ClientToken=remove_token)
    replay.pop("ResponseMetadata")
    assert replay == first_remove, (
        f"the replayed remove answered {replay!r}, first {first_remove!r}"
    )

    gone_head, gone_tail = "Member, group, or membership does not exist in directory ", "."
    refused = _refusal(lambda: dsdata.remove_group_member(
        DirectoryId=directory_id, GroupName=group, MemberName=birch))
    assert refused["Code"] == "ResourceNotFoundException", (
        f"removing birch, no longer a member, gave {refused!r}"
    )
    message = refused["Message"]
    assert message.startswith(gone_head) and message.endswith(gone_tail), (
        f"removing a non-member said {message!r}, expected "
        f"{gone_head!r} + the directory id + {gone_tail!r}"
    )

    # Replaying the add token answers as it first did; an add made after it, once visible,
    # bounds the window in which a re-run add of birch would also show.
    replay = dsdata.add_group_member(DirectoryId=directory_id, GroupName=group, MemberName=birch,
                                     ClientToken=add_token)
    replay.pop("ResponseMetadata")
    assert replay == first_add, f"the late replayed add answered {replay!r}, first {first_add!r}"
    dsdata.add_group_member(DirectoryId=directory_id, GroupName=group, MemberName=cedar)
    assert settled([alder, cedar]) == [alder, cedar], (
        "after the replayed add token and an add of cedar the group must list exactly alder "
        "and cedar"
    )
    birch_groups = _groups_of(dsdata, directory_id, birch)
    assert group not in birch_groups, (
        f"a replayed add token must not re-run the add; birch is in {birch_groups!r}"
    )

    # Restore: once alder leaves, the add refused as a duplicate succeeds again.
    dsdata.remove_group_member(DirectoryId=directory_id, GroupName=group, MemberName=alder)
    assert settled([cedar]) == [cedar], "removing alder must leave cedar alone in the group"
    dsdata.add_group_member(DirectoryId=directory_id, GroupName=group, MemberName=alder)
    assert settled([alder, cedar]) == [alder, cedar], (
        "re-adding alder after its removal must succeed"
    )



if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
