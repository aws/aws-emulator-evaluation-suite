"""create-user-pool-tag-value-past-256-chars-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-user-pool-tag-value-past-256-chars-rejected'
GROUP = 'tag-bounds'
SERVICES = ['cognito-idp']

_MAP_RULE = (
    "Map value must satisfy constraint: [Member must have length less than or equal to 256, "
    "Member must have length greater than or equal to 0]"
)


def _drop_pool(idp, pool_id: str):
    def undo() -> None:
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as err:
            if err.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return undo


def _pool_names(idp) -> set[str]:
    names: set[str] = set()
    for page in idp.get_paginator("list_user_pools").paginate(MaxResults=60):
        names.update(p["Name"] for p in page["UserPools"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A user pool tag value may hold 0 to 256 characters: both ends are stored as sent, and a
    257-character value refuses the whole CreateUserPool so no pool of that name exists.
    """
    # The SDK's own bounds check is off so the over-long value reaches the service.
    idp = ctx.client("cognito-idp", config=Config(parameter_validation=False))

    widest = "v" * 256
    kept_name = ctx.unique_name("sim2real-cup-tagv-ok-")
    kept = idp.create_user_pool(
        PoolName=kept_name, UserPoolTier="LITE",
        UserPoolTags={"sim2real": "tag-bounds", "widest": widest, "blank": ""},
    )["UserPool"]
    ctx.on_cleanup(_drop_pool(idp, kept["Id"]))

    stored = idp.list_tags_for_resource(ResourceArn=kept["Arn"])["Tags"]
    assert stored.get("widest") == widest, (
        f"the 256-character tag value came back with length {len(stored.get('widest') or '')}"
    )
    assert stored.get("blank") == "", f"the empty tag value came back as {stored.get('blank')!r}"

    refused_name = ctx.unique_name("sim2real-cup-tagv-bad-")
    over = "v" * 257
    try:
        made = idp.create_user_pool(PoolName=refused_name, UserPoolTier="LITE",
                                    UserPoolTags={"widest": over})["UserPool"]
    except ClientError as err:
        got = (err.response["Error"]["Code"], err.response["Error"]["Message"])
    else:
        ctx.on_cleanup(_drop_pool(idp, made["Id"]))
        raise AssertionError("a 257-character tag value was accepted and created a pool")
    expected = (
        "InvalidParameterException",
        f"1 validation error detected: Value '{{widest={over}}}' at 'userPoolTags' "
        f"failed to satisfy constraint: {_MAP_RULE}",
    )
    assert got == expected, (
        f"a 257-character tag value was refused with {got[0]!r}, message tail {got[1][-170:]!r}"
    )

    # A listing may trail the create; poll until the kept pool shows, then read the refused name.
    for _ in range(10):
        names = _pool_names(idp)
        if kept_name in names:
            break
        time.sleep(2)
    assert kept_name in names, "the pool created with in-bound tag values is missing from the list"
    assert refused_name not in names, "the refused CreateUserPool still left a pool of that name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
