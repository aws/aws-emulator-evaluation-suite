"""instance-profile-add-nonexistent-role-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "instance-profile-add-nonexistent-role-rejected"
GROUP = "validation"
SERVICES = ["iam"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AddRoleToInstanceProfile naming a role that does not exist is refused NoSuchEntity and leaves
    the profile empty; once the role is created the identical call attaches it.
    """
    iam = ctx.client("iam")
    profile = _profile(ctx, iam)
    role = ctx.unique_name("sim2real-ipnorole-role-")

    def roles() -> list[str]:
        return [r["RoleName"] for r in
                iam.get_instance_profile(InstanceProfileName=profile)["InstanceProfile"]["Roles"]]

    def add() -> None:
        iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=role)

    got = _error(add)
    want = ("NoSuchEntity", f"The role with name {role} cannot be found.")
    assert got == want, f"adding a role that does not exist: expected {want!r}, got {got!r}"
    assert roles() == [], f"the refused add must leave the profile empty; Roles is {roles()!r}"

    _create_role(ctx, iam, role)
    ctx.on_cleanup(_teardown(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=profile, RoleName=role), "NoSuchEntity"))
    _retry_until_role_visible(add)
    assert roles() == [role], f"once the role exists the identical add must attach it; Roles is {roles()!r}"
    holders = [p["InstanceProfileName"]
               for p in iam.list_instance_profiles_for_role(RoleName=role)["InstanceProfiles"]]
    assert holders == [profile], f"the new role must be held by exactly this profile; got {holders!r}"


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


def _retry_until_role_visible(fn, timeout_s: float = 60.0) -> None:
    """Run fn(), retrying only NoSuchEntity while a just-created role propagates; raises on deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity" or time.monotonic() > deadline:
                raise
        time.sleep(2)


def _create_role(ctx, iam, name: str) -> None:
    """A tagged EC2-trusted role with no policies under name, deleted at cleanup."""
    iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))


def _profile(ctx, iam) -> str:
    """A tagged, empty instance profile, deleted at cleanup."""
    name = ctx.unique_name("sim2real-ipnorole-prof-")
    iam.create_instance_profile(InstanceProfileName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name),
                             "NoSuchEntity"))
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
