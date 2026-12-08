"""create-user-members-read-back-by-describe-users."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-user-members-read-back-by-describe-users"
GROUP = "users"
SERVICES = ["elasticache"]

_ARN = r"arn:aws[a-z-]*:elasticache:{region}:{account}:user:{uid}"


def _gone_ok(undo, *absent_codes):
    """A cleanup that runs ``undo`` and raises on every error but the named not-found codes."""

    def _run():
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in absent_codes:
                raise

    return _run


def _read_user(ec, uid):
    """The one user DescribeUsers returns for ``uid``."""
    found = ec.describe_users(UserId=uid)["Users"]
    assert len(found) == 1, f"DescribeUsers(UserId=...) returned {len(found)} users, expected 1"
    return found[0]


def _until_active(ec, uid, budget_s=300.0):
    deadline = time.monotonic() + budget_s
    while True:
        user = _read_user(ec, uid)
        if user["Status"] == "active":
            return user
        if time.monotonic() > deadline:
            raise AssertionError(f"user still {user['Status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _listed(ec, uid):
    """The user as the unfiltered, fully paged DescribeUsers listing reports it, else None."""
    for page in ec.get_paginator("describe_users").paginate():
        for user in page["Users"]:
            if user["UserId"] == uid:
                return user
    return None


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeUsers returns the UserId, UserName, Engine and AccessString CreateUser set, the UserId
    folded to lowercase as documented, with one password counted; the full listing agrees.

    Reference: https://docs.aws.amazon.com/AmazonElastiCache/latest/APIReference/API_CreateUser.html
    """
    ec = ctx.client("elasticache")
    base = ctx.unique_name("sim2real-usr-")
    given_id = "U" + base[1:]
    uid = given_id.lower()
    user_name = ctx.unique_name("sim2real-name-")
    access = "on ~* +@all"

    created = ec.create_user(
        UserId=given_id,
        UserName=user_name,
        Engine="redis",
        Passwords=[uuid.uuid4().hex],
        AccessString=access,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone_ok(lambda: ec.delete_user(UserId=uid), "UserNotFound"))
    assert re.fullmatch(_ARN.format(region=ctx.region, account=ctx.account, uid=uid),
                        created["ARN"]), f"CreateUser returned an ARN of unexpected shape: {created['ARN']!r}"
    assert created["UserId"] == uid, (
        f"CreateUser answered UserId {created['UserId']!r}, expected the lowercase {uid!r}"
    )

    user = _until_active(ec, uid)
    observed = {k: user.get(k) for k in ("UserId", "UserName", "Engine", "AccessString", "ARN")}
    expected = {"UserId": uid, "UserName": user_name, "Engine": "redis", "AccessString": access,
                "ARN": created["ARN"]}
    assert observed == expected, f"DescribeUsers returned {observed!r}, expected {expected!r}"
    auth = user.get("Authentication")
    assert auth == {"Type": "password", "PasswordCount": 1}, (
        f"Authentication was {auth!r}, expected one password counted"
    )
    assert user.get("UserGroupIds") == [], (
        f"a user in no group listed UserGroupIds {user.get('UserGroupIds')!r}"
    )

    in_list = _listed(ec, uid)
    assert in_list is not None, "the unfiltered DescribeUsers listing does not contain the user"
    listed = {k: in_list.get(k) for k in expected}
    assert listed == expected, f"the listing reported {listed!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
