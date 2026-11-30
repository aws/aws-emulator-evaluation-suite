"""user-and-membership-operations-refuse-names-the-directory-lacks."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-and-membership-operations-refuse-names-the-directory-lacks"
GROUP = "directory-data-not-found"
SERVICES = ["ds-data"]
# Also calls ds, to create the directory, open its data access and enable a user, and ec2, to
# read the subnets the directory is placed in.

# Zone IDs where a Managed Microsoft AD cannot be placed; a zone name maps to a different zone
# in each account, so zones are picked by ID.
_UNPLACEABLE_ZONE_IDS = frozenset({"usw2-az4", "use1-az3", "use1-az5", "cac1-az4"})
_DIRECTORY_BUDGET_S = 3300.0
_DATA_ACCESS_BUDGET_S = 600.0
_PROPAGATION_BUDGET_S = 180.0
_DIRECTORY_GONE_BUDGET_S = 840.0
_DIRECTORY_ID = re.compile(r"^d-[0-9a-f]{10}$")
_DOMAIN_SID = re.compile(r"^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+$")
_NOT_FOUND = ("ResourceNotFoundException", 404)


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


def _refused(fn, what: str) -> tuple:
    """(Code, Message, HTTP status) of the ClientError fn() raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error") or {}
        status = (exc.response.get("ResponseMetadata") or {}).get("HTTPStatusCode")
        return err.get("Code"), err.get("Message"), status
    raise AssertionError(f"{what} was accepted where it must be refused; it answered {answer!r}")


def _assert_not_found(got: tuple, opening: str, directory_id: str, what: str) -> None:
    """Grade a refusal as ResourceNotFoundException (404) whose message opens with ``opening``,
    names the directory the check created and ends with a full stop."""
    code, message, status = got
    assert (code, status) == _NOT_FOUND, (
        f"expected {what} to answer {_NOT_FOUND!r}, got {(code, status)!r} with {message!r}"
    )
    text = message or ""
    assert text.startswith(opening) and text.endswith(".") and directory_id in text, (
        f"expected {what} to say {opening!r} followed by the directory id and a full stop, "
        f"got {message!r}"
    )


def _wait_for(read, done, *, budget_s: float, every_s: float, what: str):
    """Poll read() until done(value); raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() + every_s > deadline:
            raise AssertionError(f"gave up after {budget_s:.0f}s waiting for {what}; last {value!r}")
        time.sleep(every_s)


def _budget(ctx, wanted_s: float, reserve_s: float) -> float:
    """The smaller of a wait's own bound and the runner's time left less a reserve for teardown."""
    left = ctx.time_left()
    return wanted_s if left is None else max(30.0, min(wanted_s, left - reserve_s))


def _two_zone_subnets(ctx, ec2) -> tuple:
    """The run's network and one subnet in each of two placeable zones -> (vpc_id, [a, b])."""
    net = ctx.network()
    found = ec2.describe_subnets(SubnetIds=list(net.subnet_ids))["Subnets"]
    per_zone: dict = {}
    for subnet in sorted(found, key=lambda s: s["SubnetId"]):
        if subnet.get("AvailabilityZoneId") in _UNPLACEABLE_ZONE_IDS:
            continue
        per_zone.setdefault(subnet["AvailabilityZone"], subnet["SubnetId"])
    zones = sorted(per_zone)
    assert len(zones) >= 2, (
        f"a directory needs subnets in two zones; the run's network offers {len(zones)}: {per_zone!r}"
    )
    return net.vpc_id, [per_zone[zones[0]], per_zone[zones[1]]]


def _stage(ds, directory_id: str):
    """The directory's Stage, or None once DescribeDirectories no longer lists it."""
    try:
        listed = ds.describe_directories(DirectoryIds=[directory_id])["DirectoryDescriptions"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "EntityDoesNotExistException":
            return None
        raise
    return listed[0].get("Stage") if listed else None


def _remove_directory(ds, directory_id: str) -> None:
    """Delete the directory and wait until it is gone, so its network interfaces are released."""
    try:
        ds.delete_directory(DirectoryId=directory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "EntityDoesNotExistException":
            return
        raise
    _wait_for(
        lambda: _stage(ds, directory_id), lambda s: s in (None, "Deleted"),
        budget_s=_DIRECTORY_GONE_BUDGET_S, every_s=30.0,
        what=f"directory {directory_id} to be deleted",
    )


def _member_names(dsdata, directory_id: str, group: str) -> set:
    names: set = set()
    token = None
    while True:
        extra = {"NextToken": token} if token else {}
        page = dsdata.list_group_members(DirectoryId=directory_id, SAMAccountName=group, **extra)
        names |= {m.get("SAMAccountName") for m in page.get("Members") or []}
        token = page.get("NextToken")
        if not token:
            return names


def _group_names(dsdata, directory_id: str) -> set:
    names: set = set()
    token = None
    while True:
        extra = {"NextToken": token} if token else {}
        page = dsdata.list_groups(DirectoryId=directory_id, MaxResults=250, **extra)
        names |= {g.get("SAMAccountName") for g in page.get("Groups") or []}
        token = page.get("NextToken")
        if not token:
            return names


def _groups_of(dsdata, directory_id: str, member: str) -> set:
    names: set = set()
    token = None
    while True:
        extra = {"NextToken": token} if token else {}
        page = dsdata.list_groups_for_member(DirectoryId=directory_id, SAMAccountName=member, **extra)
        names |= {g.get("SAMAccountName") for g in page.get("Groups") or []}
        token = page.get("NextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DisableUser, ListGroupMembers and RemoveGroupMember refuse an absent user or group with
    ResourceNotFoundException (404) naming the directory, create neither and leave the user as it
    was; once the object exists the same calls succeed, and DisableUser turns the user off."""
    ds = ctx.client("ds")
    ec2 = ctx.client("ec2")

    vpc_id, subnets = _two_zone_subnets(ctx, ec2)
    domain = f"{ctx.unique_name('sim2real-nf-')}.example.com"
    admin_password = f"Ad{ctx.unique_name('x')[-10:]}#9q"
    directory_id = ds.create_microsoft_ad(
        Name=domain, ShortName="SIMNF", Password=admin_password, Edition="Standard",
        Description=f"sim2real {CHECK}",
        VpcSettings={"VpcId": vpc_id, "SubnetIds": subnets},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["DirectoryId"]
    ctx.on_cleanup(lambda did=directory_id: _remove_directory(ds, did))
    assert _DIRECTORY_ID.fullmatch(directory_id), (
        f"expected CreateMicrosoftAD to answer a DirectoryId matching {_DIRECTORY_ID.pattern}, "
        f"got {directory_id!r}"
    )

    _wait_for(
        lambda: _stage(ds, directory_id), lambda s: s == "Active",
        budget_s=_budget(ctx, _DIRECTORY_BUDGET_S, 1200.0), every_s=60.0,
        what=f"directory {directory_id} to reach Stage Active",
    )

    ds.enable_directory_data_access(DirectoryId=directory_id)
    _wait_for(
        lambda: ds.describe_directory_data_access(DirectoryId=directory_id)["DataAccessStatus"],
        lambda s: s == "Enabled",
        budget_s=_budget(ctx, _DATA_ACCESS_BUDGET_S, 1000.0), every_s=20.0,
        what="DataAccessStatus to reach Enabled",
    )
    dsdata = ctx.client("ds-data")

    user = ctx.unique_name("nfU")[-12:]
    group = ctx.unique_name("nfG")[-12:]

    # --- DisableUser on a name the directory lacks.
    refused = _refused(
        lambda: dsdata.disable_user(DirectoryId=directory_id, SAMAccountName=user),
        f"DisableUser for {user!r}, which the directory does not hold",
    )
    _assert_not_found(refused, "User not found in directory ", directory_id,
                      "DisableUser on an absent user")
    after = _refused(
        lambda: dsdata.describe_user(DirectoryId=directory_id, SAMAccountName=user),
        f"DescribeUser for {user!r} after the refused DisableUser",
    )
    _assert_not_found(after, "User not found in directory ", directory_id,
                      "DescribeUser after the refused DisableUser, which must create no user")

    # Restore: the user exists and is enabled, then the identical DisableUser turns it off.
    dsdata.create_user(DirectoryId=directory_id, SAMAccountName=user, GivenName="Jane",
                       Surname="Doe")
    ctx.on_cleanup(_teardown(
        lambda: dsdata.delete_user(DirectoryId=directory_id, SAMAccountName=user),
        "ResourceNotFoundException"))
    ds.reset_user_password(DirectoryId=directory_id, UserName=user,
                           NewPassword=f"Us{ctx.unique_name('y')[-10:]}#7k")
    enabled = _wait_for(
        lambda: dsdata.describe_user(DirectoryId=directory_id, SAMAccountName=user),
        lambda u: u.get("Enabled") is True,
        budget_s=_PROPAGATION_BUDGET_S, every_s=5.0,
        what=f"DescribeUser to report {user!r} enabled after its password reset",
    )
    dsdata.disable_user(DirectoryId=directory_id, SAMAccountName=user)
    disabled = _wait_for(
        lambda: dsdata.describe_user(DirectoryId=directory_id, SAMAccountName=user),
        lambda u: u.get("Enabled") is False,
        budget_s=_PROPAGATION_BUDGET_S, every_s=5.0,
        what=f"DescribeUser to report {user!r} disabled after DisableUser",
    )
    assert _DOMAIN_SID.fullmatch(enabled.get("SID") or ""), (
        f"expected DescribeUser to report a domain SID matching {_DOMAIN_SID.pattern}, got "
        f"{enabled.get('SID')!r}"
    )
    assert disabled.get("SID") == enabled.get("SID"), (
        f"expected DisableUser to change the existing user, keeping its SID; got "
        f"{disabled.get('SID')!r} after, {enabled.get('SID')!r} before"
    )

    # --- ListGroupMembers and RemoveGroupMember on a group the directory lacks.
    listed = _refused(
        lambda: dsdata.list_group_members(DirectoryId=directory_id, SAMAccountName=group),
        f"ListGroupMembers for {group!r}, which the directory does not hold",
    )
    _assert_not_found(listed, "Group not found in directory ", directory_id,
                      "ListGroupMembers on an absent group")
    removed = _refused(
        lambda: dsdata.remove_group_member(DirectoryId=directory_id, GroupName=group,
                                           MemberName=user),
        f"RemoveGroupMember of {user!r} from {group!r}, a group the directory does not hold",
    )
    _assert_not_found(removed, "Member, group, or membership does not exist in directory ",
                      directory_id, "RemoveGroupMember from an absent group")
    groups = _group_names(dsdata, directory_id)
    assert group not in groups, (
        f"expected the refused calls to create no group, but ListGroups lists {group!r}"
    )
    still = dsdata.describe_user(DirectoryId=directory_id, SAMAccountName=user)
    assert still.get("Enabled") is False and still.get("SID") == enabled.get("SID"), (
        f"expected the group refusals to leave {user!r} disabled with its SID; got "
        f"Enabled={still.get('Enabled')!r}"
    )

    # Restore: the group exists and holds the user, then the identical calls succeed.
    dsdata.create_group(DirectoryId=directory_id, SAMAccountName=group)
    ctx.on_cleanup(_teardown(
        lambda: dsdata.delete_group(DirectoryId=directory_id, SAMAccountName=group),
        "ResourceNotFoundException"))
    _wait_for(
        lambda: _group_names(dsdata, directory_id), lambda g: group in g,
        budget_s=_PROPAGATION_BUDGET_S, every_s=5.0,
        what=f"ListGroups to list {group!r} once it is created",
    )
    dsdata.add_group_member(DirectoryId=directory_id, GroupName=group, MemberName=user)
    members = _wait_for(
        lambda: _member_names(dsdata, directory_id, group), lambda m: user in m,
        budget_s=_PROPAGATION_BUDGET_S, every_s=5.0,
        what=f"ListGroupMembers of {group!r} to show {user!r}",
    )
    assert members == {user}, f"expected {group!r} to hold exactly {user!r}, got {sorted(members)!r}"
    dsdata.remove_group_member(DirectoryId=directory_id, GroupName=group, MemberName=user)
    emptied = _wait_for(
        lambda: _groups_of(dsdata, directory_id, user), lambda g: group not in g,
        budget_s=_PROPAGATION_BUDGET_S, every_s=5.0,
        what=f"ListGroupsForMember of {user!r} to drop {group!r}",
    )
    assert group not in emptied, f"expected {user!r} out of {group!r}, got {sorted(emptied)!r}"
    remaining = _member_names(dsdata, directory_id, group)
    assert remaining == set(), f"expected {group!r} to have no members, got {sorted(remaining)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
