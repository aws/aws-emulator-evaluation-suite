"""list-tags-for-resource-overlong-arn-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-tags-for-resource-overlong-arn-rejected"
GROUP = "tagging"
SERVICES = ["cognito-idp"]

# An account number no customer holds, so the refused ARN names no real pool.
_NO_ACCOUNT = "000000000000"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _quietly_gone(undo, *gone_codes: str):
    """A cleanup that tolerates only ``gone_codes`` and raises on any other error."""

    def cleanup() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return cleanup


def _tags_settle(idp, arn: str, want: dict, attempts: int = 10) -> dict:
    seen = None
    for n in range(attempts):
        seen = idp.list_tags_for_resource(ResourceArn=arn)["Tags"]
        if seen == want:
            return seen
        time.sleep(min(2**n, 8) * 0.5)
    raise AssertionError(f"the pool's tags read {seen!r}, want {want!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A user pool ARN of 2049 characters is refused as an invalid user pool ARN, exactly as one
    of 2048 is, while the pool's own ARN keeps answering with the pool's tags.
    """
    idp = ctx.client("cognito-idp")
    pool_tags = {"sim2real": CHECK, "cost-centre": "1234"}
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-tag-arn-"),
        UserPoolTier="LITE",
        UserPoolTags=pool_tags,
    )["UserPool"]
    pool_id, pool_arn = pool["Id"], pool["Arn"]
    ctx.on_cleanup(_quietly_gone(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                                 "ResourceNotFoundException"))

    _tags_settle(idp, pool_arn, pool_tags)

    stem = f"arn:aws:cognito-idp:{ctx.region}:{_NO_ACCOUNT}:userpool/{ctx.region}_"
    at_limit = stem + "z" * (2048 - len(stem))
    past_limit = at_limit + "z"
    assert (len(at_limit), len(past_limit)) == (2048, 2049), "ARN lengths miscomputed"

    for arn in (past_limit, at_limit):
        got = _refusal(lambda arn=arn: idp.list_tags_for_resource(ResourceArn=arn))
        want = ("InvalidParameterException", f"Invalid user pool ARN: {arn}")
        assert got == want, (
            f"ListTagsForResource on a {len(arn)}-character ARN answered "
            f"({got[0]!r}, <{len(got[1])} chars>), want ({want[0]!r}, <{len(want[1])} chars>); "
            f"message head {got[1][:80]!r}"
        )

    after = idp.list_tags_for_resource(ResourceArn=pool_arn)["Tags"]
    assert after == pool_tags, f"after the refusals the pool's tags read {after!r}"
    described = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    assert described.get("UserPoolTags") == pool_tags, (
        f"DescribeUserPool reports tags {described.get('UserPoolTags')!r}, want {pool_tags!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
