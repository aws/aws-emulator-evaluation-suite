"""list-roles-item-agrees-with-get-role-member-by-member."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-roles-item-agrees-with-get-role-member-by-member"
GROUP = "consistency"
SERVICES = ["iam"]

# Members ListRoles shares with GetRole; the documented omissions are checked separately.
_SHARED = (
    "Arn",
    "AssumeRolePolicyDocument",
    "CreateDate",
    "Description",
    "MaxSessionDuration",
    "MaxSigninSessionDuration",
    "Path",
    "RoleId",
    "RoleName",
)
_LIST_OMITS = ("PermissionsBoundary", "RoleLastUsed", "Tags")


def _trust(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": service},
            "Action": "sts:AssumeRole",
        }],
    })


def _guarded(undo, *gone: str):
    """Cleanup running ``undo``; only the named not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _listed_under(iam, prefix: str) -> list:
    out = []
    for page in iam.get_paginator("list_roles").paginate(PathPrefix=prefix):
        out.extend(page["Roles"])
    return out


def _listed_until(iam, prefix: str, name: str, accept, budget_s: float = 60.0) -> dict:
    """The ListRoles item for ``name`` once ``accept(item)`` holds; IAM lists converge late."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        items = [r for r in _listed_under(iam, prefix) if r["RoleName"] == name]
        if len(items) > 1:
            raise AssertionError(f"ListRoles listed the role {len(items)} times under its path")
        if items:
            last = items[0]
            if accept(last):
                return last
        if time.monotonic() > deadline:
            raise AssertionError(f"ListRoles never converged within {budget_s}s; last item {last!r}")
        time.sleep(2)


def _agree(listed: dict, got: dict, when: str) -> None:
    for member in _SHARED:
        assert member in got, f"{when}: GetRole carried no {member}; keys {sorted(got)!r}"
        assert member in listed, f"{when}: the ListRoles item carried no {member}; keys {sorted(listed)!r}"
        assert listed[member] == got[member], (
            f"{when}: {member} differs: ListRoles {listed[member]!r}, GetRole {got[member]!r}"
        )
    assert "SourceRoleTemplate" not in got and "SourceRoleTemplate" not in listed, (
        f"{when}: a role made by CreateRole carried SourceRoleTemplate: "
        f"GetRole {got.get('SourceRoleTemplate')!r}, ListRoles {listed.get('SourceRoleTemplate')!r}"
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A role's ListRoles item and its GetRole answer agree on every shared member, before and after
    an UpdateRole, while ListRoles omits the boundary and tags that GetRole carries.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListRoles.html
    """
    iam = ctx.client("iam")
    seg = ctx.unique_name("sim2real-behav-lrgr")
    path = f"/{seg}/"
    role = f"{seg}-role"
    boundary_name = f"{seg}-boundary"

    boundary_arn = iam.create_policy(
        PolicyName=boundary_name,
        Path=path,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Policy"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_policy(PolicyArn=boundary_arn), "NoSuchEntity"))

    first_description = f"role read through two surfaces {seg}"
    iam.create_role(
        RoleName=role,
        Path=path,
        AssumeRolePolicyDocument=_trust("ec2.amazonaws.com"),
        Description=first_description,
        MaxSessionDuration=7200,
        MaxSigninSessionDuration=14400,
        PermissionsBoundary=boundary_arn,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    ctx.on_cleanup(_guarded(lambda: iam.delete_role_permissions_boundary(RoleName=role), "NoSuchEntity"))

    got = iam.get_role(RoleName=role)["Role"]
    assert got["Description"] == first_description, f"GetRole Description {got['Description']!r}"
    assert got["MaxSessionDuration"] == 7200, f"GetRole MaxSessionDuration {got['MaxSessionDuration']!r}"
    assert got.get("MaxSigninSessionDuration") == 14400, (
        f"GetRole MaxSigninSessionDuration {got.get('MaxSigninSessionDuration')!r}, expected 14400"
    )
    assert got["Arn"] == f"arn:aws:iam::{ctx.account}:role{path}{role}", f"GetRole Arn {got['Arn']!r}"
    assert got["AssumeRolePolicyDocument"] == json.loads(_trust("ec2.amazonaws.com")), (
        f"GetRole trust policy {got['AssumeRolePolicyDocument']!r}"
    )
    assert got.get("PermissionsBoundary", {}).get("PermissionsBoundaryArn") == boundary_arn, (
        f"GetRole PermissionsBoundary {got.get('PermissionsBoundary')!r}"
    )
    assert {t["Key"]: t["Value"] for t in got.get("Tags", [])} == {"sim2real": CHECK}, (
        f"GetRole Tags {got.get('Tags')!r}"
    )

    listed = _listed_until(iam, path, role, lambda r: True)
    _agree(listed, got, "after CreateRole")
    for member in _LIST_OMITS:
        assert member not in listed, (
            f"ListRoles returned {member}={listed[member]!r}, an attribute it documents it omits"
        )

    second_description = f"role description after update {seg}"
    iam.update_role(RoleName=role, Description=second_description, MaxSessionDuration=10800)
    after = iam.get_role(RoleName=role)["Role"]
    assert after["Description"] == second_description, f"GetRole Description {after['Description']!r}"
    assert after["MaxSessionDuration"] == 10800, (
        f"GetRole MaxSessionDuration {after['MaxSessionDuration']!r}, expected 10800"
    )
    assert after.get("MaxSigninSessionDuration") == 14400, (
        f"an update that omits MaxSigninSessionDuration changed it to "
        f"{after.get('MaxSigninSessionDuration')!r}"
    )
    assert after["RoleId"] == got["RoleId"] and after["CreateDate"] == got["CreateDate"], (
        "UpdateRole changed the role's identity or creation date"
    )

    relisted = _listed_until(
        iam, path, role,
        lambda r: r.get("Description") == second_description and r.get("MaxSessionDuration") == 10800,
    )
    _agree(relisted, after, "after UpdateRole")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
