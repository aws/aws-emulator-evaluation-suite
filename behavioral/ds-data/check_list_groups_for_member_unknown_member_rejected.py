"""list-groups-for-member-unknown-member-rejected."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-groups-for-member-unknown-member-rejected"
GROUP = "directory-data-membership"
SERVICES = ["ds-data"]
# The directory itself, its data access switch and its deletion are made through ds.

_GONE = ("EntityDoesNotExistException", "DirectoryDoesNotExistException")


def _refusal(fn):
    """(Code, Message, Reason, HTTP status) of the ClientError fn() raises; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        error = exc.response.get("Error") or {}
        meta = exc.response.get("ResponseMetadata") or {}
        return (error.get("Code"), error.get("Message") or "", exc.response.get("Reason"),
                meta.get("HTTPStatusCode"))
    raise AssertionError(f"the call was expected to be refused but succeeded with {result!r}")


def _expect_refusal(got, want, prefix: str, what: str) -> None:
    """Code, Reason and HTTP status equal ``want``; the message is ``prefix``, the directory, a stop."""
    code, message, reason, status = got
    assert (code, reason, status) == want, f"{what}: expected {want!r}, got {got!r}"
    assert message.startswith(prefix) and message.endswith("."), (
        f"{what}: expected a message of the form {prefix!r} + directory + '.', got {message!r}")


def _deadline(ctx, reserve_s: float, cap_s: float) -> float:
    """A monotonic deadline at most cap_s away that leaves reserve_s of the check's budget."""
    left = ctx.time_left()
    span = cap_s if left is None else max(0.0, min(cap_s, left - reserve_s))
    return time.monotonic() + span


def _two_zone_subnets(ctx) -> tuple[str, list[str]]:
    """The run network's VPC and one subnet from each of two distinct Availability Zones."""
    net = ctx.network()
    ec2 = ctx.client("ec2")
    subnets = ec2.describe_subnets(SubnetIds=list(net.subnet_ids))["Subnets"]
    by_zone: dict[str, str] = {}
    for subnet in sorted(subnets, key=lambda s: s["AvailabilityZone"]):
        by_zone.setdefault(subnet["AvailabilityZone"], subnet["SubnetId"])
    picked = list(by_zone.values())[:2]
    assert len(picked) == 2, f"a directory needs subnets in two zones; the network offers {by_zone!r}"
    return net.vpc_id, picked


def _stage(ds, directory_id: str):
    """The directory's Stage, or None once ds no longer lists it."""
    try:
        found = ds.describe_directories(DirectoryIds=[directory_id])["DirectoryDescriptions"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] in _GONE:
            return None
        raise
    return found[0]["Stage"] if found else None


def _await_stage(ctx, ds, directory_id: str, want: str) -> None:
    """Poll until the directory reaches ``want``; a Failed stage or the deadline raises."""
    deadline = _deadline(ctx, reserve_s=1200.0, cap_s=3000.0)
    polls = 0
    while True:
        stage = _stage(ds, directory_id)
        if stage == want:
            return
        assert stage != "Failed", f"the directory reached Stage Failed while waiting for {want!r}"
        assert time.monotonic() < deadline, f"directory still {stage!r}, never {want!r}"
        time.sleep(min(2.0 * 1.5 ** polls, 30.0))  # a directory provisions for tens of minutes
        polls += 1


def _delete_directory(ctx, ds, directory_id: str) -> None:
    """Delete the directory and wait until ds no longer lists it, so its network can go after it."""
    try:
        ds.delete_directory(DirectoryId=directory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in _GONE:
            raise
    deadline = _deadline(ctx, reserve_s=30.0, cap_s=1500.0)
    polls = 0
    while _stage(ds, directory_id) not in (None, "Deleted"):
        assert time.monotonic() < deadline, "the directory was still deleting at the deadline"
        time.sleep(min(2.0 * 1.5 ** polls, 20.0))  # a directory takes minutes to delete
        polls += 1


def _retry_not_found(fn):
    """fn() retried while a just-written directory object is not yet readable."""
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _group_names(dsd, directory_id: str, member: str) -> set:
    """Every group SAMAccountName ListGroupsForMember reports for ``member``, all pages."""
    names, token = set(), None
    while True:
        kwargs = {"NextToken": token} if token else {}
        page = dsd.list_groups_for_member(DirectoryId=directory_id, SAMAccountName=member, **kwargs)
        names.update(g["SAMAccountName"] for g in page["Groups"])
        token = page.get("NextToken")
        if not token:
            return names


def _member_names(dsd, directory_id: str, group: str) -> list:
    """Every member SAMAccountName ListGroupMembers reports for ``group``, all pages."""
    names, token = [], None
    while True:
        kwargs = {"NextToken": token} if token else {}
        page = dsd.list_group_members(DirectoryId=directory_id, SAMAccountName=group, **kwargs)
        names.extend(m["SAMAccountName"] for m in page["Members"])
        token = page.get("NextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListGroupsForMember lists a member's groups and answers an unknown or just-deleted name with a 404
    ResourceNotFoundException, as DescribeUser and a repeated DeleteUser do for such a user; a Realm the
    directory does not trust is a 400 ValidationException with Reason INVALID_REALM."""
    ds = ctx.client("ds")
    dsd = ctx.client("ds-data")
    vpc_id, subnet_ids = _two_zone_subnets(ctx)
    domain = ctx.unique_name("sim2real-dsd-") + ".test"
    password = "Aa1!" + secrets.token_hex(12)

    directory_id = ds.create_microsoft_ad(
        Name=domain, Password=password, Edition="Standard",
        Description="sim2real ds-data membership check",
        VpcSettings={"VpcId": vpc_id, "SubnetIds": subnet_ids},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["DirectoryId"]
    ctx.on_cleanup(lambda d=directory_id: _delete_directory(ctx, ds, d))
    try:
        _exercise(ctx, ds, dsd, directory_id)
    finally:
        _delete_directory(ctx, ds, directory_id)
    assert _stage(ds, directory_id) in (None, "Deleted"), "the directory outlived its deletion"


def _exercise(ctx, ds, dsd, directory_id: str) -> None:
    _await_stage(ctx, ds, directory_id, "Active")
    ds.enable_directory_data_access(DirectoryId=directory_id)
    deadline = _deadline(ctx, reserve_s=1200.0, cap_s=900.0)
    polls = 0
    while True:
        status = ds.describe_directory_data_access(DirectoryId=directory_id)["DataAccessStatus"]
        if status == "Enabled":
            break
        assert status != "Failed", "directory data access reached Failed"
        assert time.monotonic() < deadline, f"data access still {status!r} at the deadline"
        time.sleep(min(2.0 * 1.5 ** polls, 15.0))  # enabling data access takes minutes
        polls += 1

    suffix = secrets.token_hex(4)
    user, group, absent = f"s2ru{suffix}", f"s2rg{suffix}", f"s2rx{suffix}"
    _retry_not_found(lambda: dsd.create_user(DirectoryId=directory_id, SAMAccountName=user))
    _retry_not_found(lambda: dsd.create_group(DirectoryId=directory_id, SAMAccountName=group))
    _retry_not_found(lambda: dsd.add_group_member(
        DirectoryId=directory_id, GroupName=group, MemberName=user))

    # Positive control: the legal neighbour, a member the directory holds, lists its new group.
    deadline = _deadline(ctx, reserve_s=1200.0, cap_s=120.0)
    while group not in (names := _group_names(dsd, directory_id, user)):
        assert time.monotonic() < deadline, f"{group!r} never listed for {user!r}: {sorted(names)!r}"
        time.sleep(2)

    not_found = ("ResourceNotFoundException", None, 404)
    member_missing = "Member object not found in directory "
    user_missing = "User not found in directory "

    got = _refusal(lambda: dsd.list_groups_for_member(
        DirectoryId=directory_id, SAMAccountName=absent))
    _expect_refusal(got, not_found, member_missing,
                    "ListGroupsForMember for a name the directory never held")
    got = _refusal(lambda: dsd.describe_user(DirectoryId=directory_id, SAMAccountName=absent))
    _expect_refusal(got, not_found, user_missing, "DescribeUser of the unknown name")

    # A Realm the directory neither is nor trusts is refused on the request, not as a missing member.
    got = _refusal(lambda: dsd.list_groups_for_member(
        DirectoryId=directory_id, SAMAccountName=user, Realm="corp.example.test"))
    _expect_refusal(got, ("ValidationException", "INVALID_REALM", 400),
                    "Invalid realm for directory ", "an untrusted Realm")
    assert group in _group_names(dsd, directory_id, user), (
        f"the refused calls must leave {user!r} a member of {group!r}")

    dsd.delete_user(DirectoryId=directory_id, SAMAccountName=user)
    deadline = _deadline(ctx, reserve_s=1200.0, cap_s=120.0)
    while True:
        try:
            dsd.list_groups_for_member(DirectoryId=directory_id, SAMAccountName=user)
        except ClientError as exc:
            error = exc.response.get("Error") or {}
            got = (error.get("Code"), error.get("Message") or "", exc.response.get("Reason"),
                   (exc.response.get("ResponseMetadata") or {}).get("HTTPStatusCode"))
            break
        assert time.monotonic() < deadline, f"{user!r} still resolvable after DeleteUser"
        time.sleep(2)
    _expect_refusal(got, not_found, member_missing, "ListGroupsForMember for the deleted user")
    got = _refusal(lambda: dsd.delete_user(DirectoryId=directory_id, SAMAccountName=user))
    _expect_refusal(got, not_found, user_missing, "a second DeleteUser")
    deadline = _deadline(ctx, reserve_s=1200.0, cap_s=120.0)
    while user in (members := _member_names(dsd, directory_id, group)):
        assert time.monotonic() < deadline, f"the deleted user stayed in {group!r}: {members!r}"
        time.sleep(2)
    dsd.delete_group(DirectoryId=directory_id, SAMAccountName=group)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
