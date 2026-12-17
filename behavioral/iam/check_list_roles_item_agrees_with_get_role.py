"""list-roles-item-agrees-with-get-role."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-roles-item-agrees-with-get-role"
GROUP = "list_get_relation"
SERVICES = ["iam"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "ec2.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}

_BOUNDARY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}],
}

# Members a ListRoles item and the GetRole output must carry with equal values.
_SHARED = ("Arn", "AssumeRolePolicyDocument", "CreateDate", "MaxSessionDuration", "Path",
           "RoleId", "RoleName")
# Members the API reference says ListRoles leaves out of each item.
_LIST_OMITS = ("PermissionsBoundary", "RoleLastUsed", "Tags")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_role(iam, name: str) -> None:
    try:
        iam.delete_role_permissions_boundary(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=name)


def _listed(iam, path: str, names: set[str]) -> dict:
    """ListRoles items under ``path``, polled until every name in ``names`` is listed."""
    items: dict = {}
    for attempt in range(10):
        pages = iam.get_paginator("list_roles").paginate(PathPrefix=path)
        items = {r["RoleName"]: r for page in pages for r in page["Roles"]}
        if names <= set(items):
            return items
        time.sleep(min(2.0, 0.5 * (attempt + 1)))
    raise AssertionError(f"ListRoles under the check's path listed {sorted(items)!r}, "
                         f"never all of {sorted(names)!r}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For each role, its ListRoles item and its GetRole output agree on every shared member, both
    carry MaxSigninSessionDuration (an IAM Role member beside MaxSessionDuration), and the item
    leaves out the permissions boundary, last-used data and tags GetRole returns.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListRoles.html
    """
    iam = ctx.client("iam")
    path = f"/{ctx.unique_name('sim2real-lr-')}/"
    tag_set = [{"Key": "sim2real", "Value": CHECK}]

    boundary_name = ctx.unique_name("sim2real-lr-boundary-")
    boundary_arn = iam.create_policy(
        PolicyName=boundary_name, PolicyDocument=json.dumps(_BOUNDARY), Tags=tag_set,
        Description="sim2real permissions boundary",
    )["Policy"]["Arn"]
    ctx.on_cleanup(_teardown(lambda a=boundary_arn: iam.delete_policy(PolicyArn=a),
                             "NoSuchEntity"))

    full = ctx.unique_name("sim2real-lr-full-")
    iam.create_role(
        RoleName=full, Path=path, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Description="role whose list and get views are compared", MaxSessionDuration=7200,
        PermissionsBoundary=boundary_arn, Tags=tag_set,
    )
    ctx.on_cleanup(_teardown(lambda n=full: _delete_role(iam, n), "NoSuchEntity"))

    bare = ctx.unique_name("sim2real-lr-bare-")
    iam.create_role(RoleName=bare, Path=path, AssumeRolePolicyDocument=json.dumps(_TRUST),
                    Tags=tag_set)
    ctx.on_cleanup(_teardown(lambda n=bare: _delete_role(iam, n), "NoSuchEntity"))

    items = _listed(iam, path, {full, bare})
    assert set(items) == {full, bare}, (
        f"ListRoles under the check's own path returned {sorted(items)!r}, expected its two roles"
    )

    got = {name: iam.get_role(RoleName=name)["Role"] for name in (full, bare)}
    for name in (full, bare):
        item, role = items[name], got[name]
        for member in _SHARED:
            assert member in item, f"ListRoles item for {name!r} lacks {member!r}: {sorted(item)!r}"
            assert item[member] == role[member], (
                f"{member} differs for {name!r}: ListRoles {item[member]!r}, "
                f"GetRole {role[member]!r}"
            )
        assert "MaxSigninSessionDuration" in item and "MaxSigninSessionDuration" in role, (
            f"MaxSigninSessionDuration missing for {name!r}: ListRoles "
            f"{item.get('MaxSigninSessionDuration')!r}, GetRole {role.get('MaxSigninSessionDuration')!r}"
        )
        for member in ("Description", "MaxSigninSessionDuration"):
            assert item.get(member) == role.get(member), (
                f"{member} differs for {name!r}: ListRoles {item.get(member)!r}, "
                f"GetRole {role.get(member)!r}"
            )
        assert isinstance(role.get("RoleLastUsed"), dict), (
            f"GetRole for {name!r} returned RoleLastUsed {role.get('RoleLastUsed')!r}, not a structure"
        )
        leaked = [m for m in _LIST_OMITS if m in item]
        assert not leaked, f"ListRoles item for {name!r} carries {leaked!r}, which it omits"

    f_item, f_role, b_role = items[full], got[full], got[bare]
    assert f_item["Arn"] == f"arn:aws:iam::{ctx.account}:role{path}{full}", (
        f"the role's ARN is {f_item['Arn']!r}, not the account, path and name it was created with"
    )
    assert f_item["Path"] == path, f"the role's Path is {f_item['Path']!r}, expected {path!r}"
    assert f_item["AssumeRolePolicyDocument"] == _TRUST, (
        f"the listed trust policy is {f_item['AssumeRolePolicyDocument']!r}, not the one sent"
    )
    assert f_item["MaxSessionDuration"] == 7200, (
        f"the listed MaxSessionDuration is {f_item['MaxSessionDuration']!r}, expected 7200"
    )
    assert f_item["Description"] == "role whose list and get views are compared", (
        f"the listed Description is {f_item['Description']!r}"
    )
    assert items[bare]["MaxSessionDuration"] == 3600, (
        f"a role created without MaxSessionDuration lists {items[bare]['MaxSessionDuration']!r}, "
        f"expected the 3600 default"
    )
    assert "Description" not in b_role, (
        f"a role created without a description reads back {b_role.get('Description')!r}"
    )
    assert items[full]["RoleId"] != items[bare]["RoleId"], "two roles share one RoleId"
    assert f_role["PermissionsBoundary"] == {
        "PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": boundary_arn,
    }, f"GetRole PermissionsBoundary is {f_role.get('PermissionsBoundary')!r}"
    assert f_role["Tags"] == tag_set, f"GetRole Tags are {f_role.get('Tags')!r}, expected {tag_set!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
