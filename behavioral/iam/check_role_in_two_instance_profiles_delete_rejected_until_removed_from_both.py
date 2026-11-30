"""role-in-two-instance-profiles-delete-rejected-until-removed-from-both."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "role-in-two-instance-profiles-delete-rejected-until-removed-from-both"
GROUP = "ordering"
SERVICES = ["iam"]

_IN_PROFILE = "Cannot delete entity, must remove roles from instance profile first."


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role may sit in several instance profiles, and DeleteRole stays refused with DeleteConflict
    until it is removed from every one of them; removing it from one profile is not enough.
    """
    iam = ctx.client("iam")
    role = _role(ctx, iam)
    first = _profile(ctx, iam)
    second = _profile(ctx, iam)
    _add(ctx, iam, first, role)
    _add(ctx, iam, second, role)

    held_by = sorted(p["InstanceProfileName"]
                     for p in iam.list_instance_profiles_for_role(RoleName=role)["InstanceProfiles"])
    assert held_by == sorted([first, second]), (
        f"the role must be in both profiles before the deletes; ListInstanceProfilesForRole gave "
        f"{len(held_by)} profile(s): {held_by!r}"
    )

    iam.remove_role_from_instance_profile(InstanceProfileName=first, RoleName=role)
    got = _error(lambda: iam.delete_role(RoleName=role))
    assert got == ("DeleteConflict", _IN_PROFILE), (
        f"DeleteRole while the role is still in the second profile: expected "
        f"('DeleteConflict', {_IN_PROFILE!r}), got {got!r}"
    )
    assert iam.get_role(RoleName=role)["Role"]["RoleName"] == role, "the refused delete removed the role"
    left = [p["InstanceProfileName"]
            for p in iam.list_instance_profiles_for_role(RoleName=role)["InstanceProfiles"]]
    assert left == [second], f"after one removal only the second profile may hold the role; got {left!r}"
    emptied = iam.get_instance_profile(InstanceProfileName=first)["InstanceProfile"]["Roles"]
    assert emptied == [], f"the first profile must be empty after the removal; got {emptied!r}"

    iam.remove_role_from_instance_profile(InstanceProfileName=second, RoleName=role)
    iam.delete_role(RoleName=role)
    got = _error(lambda: iam.get_role(RoleName=role))
    want = ("NoSuchEntity", f"The role with name {role} cannot be found.")
    assert got == want, f"once out of both profiles the delete must take: expected {want!r}, got {got!r}"


def _error(fn) -> tuple[str, str]:
    """(code, message) of a call real AWS refuses; an unexpected SUCCESS raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found means it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _role(ctx, iam) -> str:
    """A tagged EC2-trusted role with no policies, deleted at cleanup."""
    name = ctx.unique_name("sim2real-ip2-role-")
    iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return name


def _profile(ctx, iam) -> str:
    """A tagged, empty instance profile, deleted at cleanup."""
    name = ctx.unique_name("sim2real-ip2-prof-")
    iam.create_instance_profile(InstanceProfileName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name),
                             "NoSuchEntity"))
    return name


def _add(ctx, iam, profile: str, role: str) -> None:
    """Put role into profile; cleanup removes it again before either is deleted."""
    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=role)
    ctx.on_cleanup(_teardown(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=profile, RoleName=role), "NoSuchEntity"))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
