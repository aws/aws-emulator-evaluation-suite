"""list-groups-items-agree-with-get-group."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-groups-items-agree-with-get-group"
GROUP = "representation"
SERVICES = ["cognito-idp"]

_FIELDS = ("GroupName", "UserPoolId", "Description", "RoleArn", "Precedence",
           "CreationDate", "LastModifiedDate")


def _undo(call, gone_code: str):
    """A cleanup that runs ``call`` and treats only ``gone_code`` as already deleted."""

    def cleanup() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone_code:
                raise

    return cleanup


def _group_role(ctx, iam) -> str:
    """A role the group names; Cognito stores its ARN and never assumes it here."""
    name = ctx.unique_name("sim2real-grp-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "cognito-idp.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _listed(idp, pool_id: str) -> dict:
    """Every ListGroups item of the pool, one group per page, keyed by name."""
    items = {}
    pages = idp.get_paginator("list_groups").paginate(
        UserPoolId=pool_id, PaginationConfig={"PageSize": 1})
    for page in pages:
        for group in page["Groups"]:
            items[group["GroupName"]] = group
    return items


def _view(group: dict) -> dict:
    return {field: group.get(field) for field in _FIELDS}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each ListGroups item, paged one group at a time, carries the same seven fields GetGroup
    returns for that group, after an update and for a group created with no optional fields.
    """
    idp = ctx.client("cognito-idp")
    role_arn = _group_role(ctx, ctx.client("iam"))

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-grp-agree-"), UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                         "ResourceNotFoundException"))

    full = ctx.unique_name("sim2real-full-")
    bare = ctx.unique_name("sim2real-bare-")
    edited = ctx.unique_name("sim2real-edited-")
    idp.create_group(UserPoolId=pool_id, GroupName=full, Description="reviewers of orders",
                     RoleArn=role_arn, Precedence=3)
    idp.create_group(UserPoolId=pool_id, GroupName=bare)
    idp.create_group(UserPoolId=pool_id, GroupName=edited, Description="before", Precedence=9)
    idp.update_group(UserPoolId=pool_id, GroupName=edited, Description="after", Precedence=0,
                     RoleArn=role_arn)

    expected_names = {full, bare, edited}
    fetched = {name: _view(idp.get_group(UserPoolId=pool_id, GroupName=name)["Group"])
               for name in expected_names}
    assert fetched[edited]["Description"] == "after" and fetched[edited]["Precedence"] == 0, (
        f"GetGroup after UpdateGroup returned {fetched[edited]!r}"
    )
    assert fetched[bare]["Description"] is None and fetched[bare]["RoleArn"] is None, (
        f"a group created with only a name reads back as {fetched[bare]!r}"
    )

    # ListGroups may trail the writes; poll until every group appears with its current fields.
    deadline = time.monotonic() + 60
    while True:
        listed = _listed(idp, pool_id)
        views = {name: _view(item) for name, item in listed.items()}
        if set(views) == expected_names and views == fetched:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListGroups items {views!r} never matched the GetGroup outputs {fetched!r}"
            )
        time.sleep(2)

    assert views[full]["RoleArn"] == role_arn and views[full]["Precedence"] == 3, (
        f"the listed group created with every field reads {views[full]!r}"
    )
    assert views[edited]["LastModifiedDate"] >= views[edited]["CreationDate"], (
        f"the updated group's LastModifiedDate {views[edited]['LastModifiedDate']!r} precedes "
        f"its CreationDate {views[edited]['CreationDate']!r}"
    )
    assert {v["UserPoolId"] for v in views.values()} == {pool_id}, (
        f"listed items name pools {sorted({v['UserPoolId'] for v in views.values()})!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
