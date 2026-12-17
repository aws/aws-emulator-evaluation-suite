"""list-instance-profiles-entry-agrees-with-get-instance-profile-but-omits-tags."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-instance-profiles-entry-agrees-with-get-instance-profile-but-omits-tags"
GROUP = "list-get-agreement"
SERVICES = ["iam"]

_PROFILE_FIELDS = ("Arn", "CreateDate", "InstanceProfileId", "InstanceProfileName", "Path")
_ROLE_FIELDS = ("Arn", "CreateDate", "Path", "RoleId", "RoleName", "AssumeRolePolicyDocument")

_EC2_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
)


def _gone_ok(undo):
    """Run ``undo``; only NoSuchEntity means the thing is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    return run_undo


def _entry(iam, prefix: str, name: str):
    """The ListInstanceProfiles entry for ``name`` under ``prefix``, across every page, or None."""
    for page in iam.get_paginator("list_instance_profiles").paginate(PathPrefix=prefix):
        for item in page["InstanceProfiles"]:
            if item["InstanceProfileName"] == name:
                return item
    return None


def _poll(read, done, what: str, budget_s: float = 60.0):
    """Re-run ``read`` until ``done(result)`` holds; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"after {budget_s}s still waiting for {what}; last read {result!r}")
        time.sleep(1)


def _compare(listed: dict, got: dict, stage: str) -> None:
    for field in _PROFILE_FIELDS:
        assert listed[field] == got[field], (
            f"{stage}, {field}: ListInstanceProfiles has {listed[field]!r}, "
            f"GetInstanceProfile has {got[field]!r}"
        )
    assert len(listed["Roles"]) == len(got["Roles"]), (
        f"{stage}: ListInstanceProfiles carries {len(listed['Roles'])} role(s), "
        f"GetInstanceProfile {len(got['Roles'])}"
    )
    for mine, theirs in zip(listed["Roles"], got["Roles"]):
        for field in _ROLE_FIELDS:
            assert mine[field] == theirs[field], (
                f"{stage}, role {field}: listed {mine[field]!r}, got {theirs[field]!r}"
            )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A ListInstanceProfiles entry matches GetInstanceProfile on identity, path and its role, before
    and after the role is removed, while only GetInstanceProfile returns the profile's tags.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListInstanceProfiles.html
    """
    iam = ctx.client("iam")
    path = "/" + ctx.unique_name("sim2real-ip-path-") + "/"
    role = ctx.unique_name("sim2real-ip-role-")
    profile = ctx.unique_name("sim2real-ip-")
    profile_tags = [{"Key": "sim2real", "Value": CHECK}, {"Key": "tier", "Value": "batch-workers"}]

    iam.create_role(
        RoleName=role, Path=path, AssumeRolePolicyDocument=_EC2_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role)))

    iam.create_instance_profile(InstanceProfileName=profile, Path=path, Tags=profile_tags)
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_instance_profile(InstanceProfileName=profile)))

    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=role)
    ctx.on_cleanup(_gone_ok(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=profile, RoleName=role)
    ))

    listed = _poll(
        lambda: _entry(iam, path, profile),
        lambda e: e is not None and len(e["Roles"]) == 1,
        "the profile to list with its role",
    )
    got = iam.get_instance_profile(InstanceProfileName=profile)["InstanceProfile"]
    _compare(listed, got, "with its role")
    assert got["Roles"][0]["RoleName"] == role, (
        f"the profile's role is {got['Roles'][0]['RoleName']!r}, expected the role added to it"
    )
    want_arn = f"arn:aws:iam::{ctx.account}:instance-profile{path}{profile}"
    assert got["Arn"] == want_arn, f"profile Arn {got['Arn']!r}, expected {want_arn!r}"

    got_tags = {t["Key"]: t["Value"] for t in got.get("Tags", [])}
    want_tags = {t["Key"]: t["Value"] for t in profile_tags}
    assert got_tags == want_tags, f"GetInstanceProfile Tags {got_tags!r}, expected {want_tags!r}"
    assert "Tags" not in listed, (
        f"ListInstanceProfiles returned Tags {listed.get('Tags')!r}; the listing omits tags"
    )

    iam.remove_role_from_instance_profile(InstanceProfileName=profile, RoleName=role)
    emptied = _poll(
        lambda: _entry(iam, path, profile),
        lambda e: e is not None and e["Roles"] == [],
        "the listed profile to drop its role",
    )
    got_empty = _poll(
        lambda: iam.get_instance_profile(InstanceProfileName=profile)["InstanceProfile"],
        lambda p: p["Roles"] == [],
        "GetInstanceProfile to drop the role",
    )
    _compare(emptied, got_empty, "after the role was removed")
    assert got_empty["InstanceProfileId"] == got["InstanceProfileId"], (
        "removing the role changed the profile's InstanceProfileId"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
