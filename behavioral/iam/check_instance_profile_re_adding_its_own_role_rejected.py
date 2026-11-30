"""instance-profile-re-adding-its-own-role-rejected."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "instance-profile-re-adding-its-own-role-rejected"
GROUP = "validation"
SERVICES = ["iam"]

_ONE_ROLE = "Cannot exceed quota for InstanceSessionsPerInstanceProfile: 1"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AddRoleToInstanceProfile is not idempotent: re-adding the role the profile already holds is
    refused LimitExceeded and lists the role once, so a retrying provisioner must read before it adds.
    """
    iam = ctx.client("iam")
    role = _role(ctx, iam)
    profile = _profile(ctx, iam)

    def roles() -> list[str]:
        return [r["RoleName"] for r in
                iam.get_instance_profile(InstanceProfileName=profile)["InstanceProfile"]["Roles"]]

    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=role)
    ctx.on_cleanup(_teardown(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=profile, RoleName=role), "NoSuchEntity"))
    assert roles() == [role], f"positive control: the first add must land; Roles is {roles()!r}"

    got = _error(lambda: iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=role))
    assert got == ("LimitExceeded", _ONE_ROLE), (
        f"re-adding the role the profile already holds: expected ('LimitExceeded', {_ONE_ROLE!r}), "
        f"got {got!r}"
    )
    assert roles() == [role], f"the refused re-add must leave the role listed exactly once; got {roles()!r}"
    holders = [p["InstanceProfileName"]
               for p in iam.list_instance_profiles_for_role(RoleName=role)["InstanceProfiles"]]
    assert holders == [profile], f"the role must be in exactly this one profile; got {holders!r}"

    iam.remove_role_from_instance_profile(InstanceProfileName=profile, RoleName=role)
    assert roles() == [], f"removing the role must empty the profile; Roles is {roles()!r}"
    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=role)
    assert roles() == [role], f"with the slot free the identical add must land; Roles is {roles()!r}"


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
    name = ctx.unique_name("sim2real-ipreadd-role-")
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
    name = ctx.unique_name("sim2real-ipreadd-prof-")
    iam.create_instance_profile(InstanceProfileName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name),
                             "NoSuchEntity"))
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
