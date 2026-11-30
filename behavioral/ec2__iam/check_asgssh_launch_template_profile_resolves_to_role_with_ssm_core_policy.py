"""asgssh-launch-template-profile-resolves-to-role-with-ssm-core-policy."""

from __future__ import annotations

import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asgssh-launch-template-profile-resolves-to-role-with-ssm-core-policy"
GROUP = "derived-lookup"
SERVICES = ["ec2", "iam"]


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The launch template's profile name resolves through GetInstanceProfile to its single role,
    whose trust policy round-trips and whose only attached policy is AmazonSSMManagedInstanceCore.
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    role = _role(ctx, iam, ssm_core=True)
    profile = _profile(ctx, iam, role)
    name = ctx.unique_name("sim2real-asgssh-lt-")
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=name, TagSpecifications=_tagspec("launch-template", name),
        LaunchTemplateData={"InstanceType": "t3.micro", "IamInstanceProfile": {"Name": profile}},
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                                     f"launch template {lt_id}"))

    data = ec2.describe_launch_template_versions(
        LaunchTemplateId=lt_id, Versions=["$Latest"])["LaunchTemplateVersions"][0]["LaunchTemplateData"]
    named = data.get("IamInstanceProfile", {}).get("Name")
    assert named == profile, f"the template should name profile {profile!r}; got {named!r}"
    ip = iam.get_instance_profile(InstanceProfileName=named)["InstanceProfile"]
    roles = [r["RoleName"] for r in ip["Roles"]]
    assert roles == [role], f"profile {named!r} should hold exactly {role!r}; got {roles!r}"
    trust = ip["Roles"][0]["AssumeRolePolicyDocument"]
    trust = json.loads(trust) if isinstance(trust, str) else trust
    assert trust == _EC2_TRUST, f"the role's trust policy should round-trip; got {trust!r}"

    attached = []
    for page in iam.get_paginator("list_attached_role_policies").paginate(RoleName=roles[0]):
        attached += [(p["PolicyName"], p["PolicyArn"]) for p in page["AttachedPolicies"]]
    assert attached == [("AmazonSSMManagedInstanceCore", _SSM_CORE)], (
        f"{role} should carry exactly the SSM core managed policy; got {attached!r}")

def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag at CREATE, in the same call: an id-only EC2 resource can be found by tag only."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "asgssh"}, {"Key": "Name", "Value": name}]}]


def _teardown(fn, what: str, *, timeout_s: float = 180.0) -> None:
    """Run one delete for on_cleanup, retrying a dependency that is still draining.

    A NotFound counts as done; anything else, or a dependency that never drains, raises.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code or code == "NoSuchEntity":
                return
            retryable = code in ("DependencyViolation", "InvalidNetworkInterface.InUse",
                                 "DeleteConflict", "ResourceInUse", "ScalingActivityInProgress")
            if not retryable or time.monotonic() > deadline:
                raise RuntimeError(f"{what}: {code}: {exc}") from exc
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc
        time.sleep(5.0)


_EC2_TRUST = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}


_SSM_CORE = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"


def _role(ctx, iam, *, ssm_core: bool) -> str:
    """An EC2-assumable role, optionally with AmazonSSMManagedInstanceCore attached."""
    name = ctx.unique_name("sim2real-asgssh-role-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_EC2_TRUST),
                    Tags=[{"Key": "sim2real", "Value": "asgssh"}])
    ctx.on_cleanup(lambda: _teardown(lambda: iam.delete_role(RoleName=name), f"role {name}"))
    if ssm_core:
        iam.attach_role_policy(RoleName=name, PolicyArn=_SSM_CORE)
        ctx.on_cleanup(lambda: _teardown(
            lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_SSM_CORE),
            f"policy attachment on {name}"))
    return name


def _profile(ctx, iam, role: str | None) -> str:
    """An instance profile holding `role` (or empty); the role is removed before the delete."""
    name = ctx.unique_name("sim2real-asgssh-profile-")
    iam.create_instance_profile(InstanceProfileName=name,
                                Tags=[{"Key": "sim2real", "Value": "asgssh"}])
    ctx.on_cleanup(lambda: _teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name),
                                     f"instance profile {name}"))
    if role:
        iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=role)
        ctx.on_cleanup(lambda: _teardown(
            lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=role),
            f"role {role} in profile {name}"))
    return name

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
