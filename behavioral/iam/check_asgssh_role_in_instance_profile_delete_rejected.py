"""asgssh-role-in-instance-profile-delete-rejected."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asgssh-role-in-instance-profile-delete-rejected"
GROUP = "negative-boundary"
SERVICES = ["iam"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An instance profile and an attached managed policy block DeleteRole independently: clearing
    only one still leaves the other's DeleteConflict standing, and only clearing both lets the
    identical delete through.
    """
    iam = ctx.client("iam")
    role = _role(ctx, iam)
    profile = _profile(ctx, iam, role)
    iam.attach_role_policy(RoleName=role, PolicyArn=_SSM_CORE)
    ctx.on_cleanup(lambda: _teardown(
        lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_SSM_CORE)))

    code, message = _error(lambda: iam.delete_role(RoleName=role))
    assert (code, message) == ("DeleteConflict", _IN_PROFILE), (
        f"role in a profile and carrying an attached policy: expected "
        f"('DeleteConflict', {_IN_PROFILE!r}), got {(code, message)!r}")
    held = [r["RoleName"] for r in
            iam.get_instance_profile(InstanceProfileName=profile)["InstanceProfile"]["Roles"]]
    assert held == [role], f"the refusal must leave the role in the profile; got {held!r}"

    # Clear only the profile membership: the attached policy is now the sole dependency.
    iam.remove_role_from_instance_profile(InstanceProfileName=profile, RoleName=role)
    code, message = _error(lambda: iam.delete_role(RoleName=role))
    assert (code, message) == ("DeleteConflict", _POLICY_ATTACHED), (
        f"profile cleared but the policy is still attached: expected "
        f"('DeleteConflict', {_POLICY_ATTACHED!r}), got {(code, message)!r}")
    attached = {p["PolicyArn"] for p in
                iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"]}
    assert _SSM_CORE in attached, f"the refusal must leave the policy attached; got {attached!r}"

    # Clear the remaining dependency: the identical delete now goes through.
    iam.detach_role_policy(RoleName=role, PolicyArn=_SSM_CORE)
    iam.delete_role(RoleName=role)
    code, message = _error(lambda: iam.get_role(RoleName=role))
    assert (code, message) == ("NoSuchEntity", f"The role with name {role} cannot be found."), (
        f"after both repairs {role} should be gone; get_role gave {(code, message)!r}")


_IN_PROFILE = "Cannot delete entity, must remove roles from instance profile first."
_POLICY_ATTACHED = "Cannot delete entity, must detach all policies first."


def _error(fn) -> tuple[str, str]:
    """(code, message) of a call real AWS refuses; an unexpected SUCCESS raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str) -> None:
    """Run undo() for on_cleanup; only the resource's own not-found codes mean it is gone."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in (*not_found, "NoSuchEntity"):
            raise


_EC2_TRUST = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}


_SSM_CORE = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"


def _role(ctx, iam) -> str:
    """An EC2-assumable role, deleted at cleanup."""
    name = ctx.unique_name("sim2real-asgssh-role-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_EC2_TRUST),
                    Tags=[{"Key": "sim2real", "Value": "asgssh"}])
    ctx.on_cleanup(lambda: _teardown(lambda: iam.delete_role(RoleName=name)))
    return name


def _profile(ctx, iam, role: str) -> str:
    """An instance profile holding `role`; both are removed at cleanup."""
    name = ctx.unique_name("sim2real-asgssh-profile-")
    iam.create_instance_profile(InstanceProfileName=name,
                                Tags=[{"Key": "sim2real", "Value": "asgssh"}])
    ctx.on_cleanup(lambda: _teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name)))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=role)
    ctx.on_cleanup(lambda: _teardown(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=role)))
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
