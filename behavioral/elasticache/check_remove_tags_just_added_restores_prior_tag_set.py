"""remove-tags-just-added-restores-prior-tag-set."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "remove-tags-just-added-restores-prior-tag-set"
GROUP = "tags"
SERVICES = ["elasticache"]


def _gone_ok(undo, *absent_codes):
    """A cleanup that runs ``undo`` and raises on every error but the named not-found codes."""

    def _run():
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in absent_codes:
                raise

    return _run


def _pairs(tag_list):
    return {t["Key"]: t["Value"] for t in tag_list}


def _listed_until(ec, arn, want, budget_s=60.0):
    """ListTagsForResource polled until it equals ``want``; raises quoting the last answer."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _pairs(ec.list_tags_for_resource(ResourceName=arn)["TagList"])
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"ListTagsForResource answered {got!r}, expected {want!r}")
        time.sleep(2)


def _until_active(ec, uid, budget_s=300.0):
    deadline = time.monotonic() + budget_s
    while True:
        status = ec.describe_users(UserId=uid)["Users"][0]["Status"]
        if status == "active":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"user still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """On a user, removing exactly the keys just added returns ListTagsForResource to the tag set
    listed before the add, creation tags and their values intact, and the remove answers that set.

    Reference: https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/Tagging-Resources.html
    """
    ec = ctx.client("elasticache")
    uid = ctx.unique_name("sim2real-tagusr-")
    before = {"sim2real": CHECK, "purpose": "audit", "zone": ""}

    made = ec.create_user(
        UserId=uid,
        UserName=uid,
        Engine="redis",
        Passwords=[uuid.uuid4().hex],
        AccessString="on ~* +@all",
        Tags=[{"Key": k, "Value": v} for k, v in before.items()],
    )
    ctx.on_cleanup(_gone_ok(lambda: ec.delete_user(UserId=uid), "UserNotFound"))
    arn = made["ARN"]
    arn_shape = rf"arn:aws[a-z-]*:elasticache:{re.escape(ctx.region)}:{ctx.account}:user:{uid}"
    assert re.fullmatch(arn_shape, arn), f"CreateUser answered ARN {arn!r}, not {arn_shape!r}"
    _until_active(ec, uid)
    _listed_until(ec, arn, before)

    added = {"rotation": "weekly", "owner-team": "identity"}
    ec.add_tags_to_resource(ResourceName=arn,
                            Tags=[{"Key": k, "Value": v} for k, v in added.items()])
    _listed_until(ec, arn, {**before, **added})

    answer = ec.remove_tags_from_resource(ResourceName=arn, TagKeys=sorted(added))
    assert _pairs(answer["TagList"]) == before, (
        f"RemoveTagsFromResource answered {_pairs(answer['TagList'])!r}, expected {before!r}"
    )
    restored = _listed_until(ec, arn, before)
    assert not set(added) & set(restored), f"removed keys still listed: {restored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
