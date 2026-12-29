"""update-user-pool-reserved-tag-key-rejected-after-dropping-the-omitted-tags."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-user-pool-reserved-tag-key-rejected-after-dropping-the-omitted-tags"
GROUP = "pool-tags"
SERVICES = ["cognito-idp"]


def _gone_ok(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; an accepted call fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned keys {sorted(out)!r}")


def _tags_settle(ctx, idp, arn: str, want: dict) -> dict:
    """Poll ListTagsForResource until it reads ``want``, or return the last read at the deadline."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    while True:
        seen = idp.list_tags_for_resource(ResourceArn=arn)["Tags"]
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateUserPool refuses UserPoolTags holding an aws: key with InvalidParameterException, yet the
    keys the new set omits are already removed and none of its own tags apply; an ordinary set then
    replaces the tags whole.
    """
    idp = ctx.client("cognito-idp")
    created = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-pooltags-"),
        UserPoolTags={"sim2real": CHECK, "stage": "first"},
    )["UserPool"]
    pool_id, pool_arn = created["Id"], created["Arn"]
    ctx.on_cleanup(_gone_ok(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p),
                            "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), (
        f"user pool id {pool_id!r} is not <region>_<id>"
    )
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:cognito-idp:{re.escape(ctx.region)}:\d{{12}}:userpool/{re.escape(pool_id)}",
        pool_arn,
    ), f"user pool ARN {pool_arn!r} does not name the pool"

    before = _tags_settle(ctx, idp, pool_arn, {"sim2real": CHECK, "stage": "first"})
    assert before == {"sim2real": CHECK, "stage": "first"}, f"tags after create were {before!r}"

    got = _refusal(lambda: idp.update_user_pool(
        UserPoolId=pool_id,
        UserPoolTags={"sim2real": CHECK, "stage": "second", "aws:owner": "team"},
    ))
    assert got == (
        "InvalidParameterException",
        "Caller is an end user and not allowed to mutate system tags",
    ), f"an aws: tag key on UpdateUserPool gave {got!r}"
    kept = _tags_settle(ctx, idp, pool_arn, {"sim2real": CHECK})
    assert kept == {"sim2real": CHECK}, (
        f"after the refused update the tags read {kept!r}, expected only the key both sets share"
    )
    described = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"].get("UserPoolTags")
    assert described == kept, f"DescribeUserPool tags after the refusal were {described!r}"

    idp.update_user_pool(UserPoolId=pool_id, UserPoolTags={"sim2real": CHECK, "owner": "team"})
    after = _tags_settle(ctx, idp, pool_arn, {"sim2real": CHECK, "owner": "team"})
    assert after == {"sim2real": CHECK, "owner": "team"}, (
        f"the accepted update left tags {after!r}, expected the new set to replace the old"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
