"""tag-resource-non-numeric-account-arn-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-non-numeric-account-arn-rejected"
GROUP = "tagging"
SERVICES = ["cognito-idp"]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _guarded(undo, *gone: str):
    """Cleanup that treats only the named not-found codes as already deleted."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResource refuses an ARN whose account field is not numeric, leaving the pool's tags
    as they were, while the pool's own ARN in the same call shape is tagged.
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-tagarn-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id, pool_arn = pool["Id"], pool["Arn"]
    ctx.on_cleanup(
        _guarded(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )

    fields = pool_arn.split(":")
    assert len(fields) == 6 and fields[4] == ctx.account, (
        f"pool ARN has {len(fields)} fields and an account field of {len(fields[4])} characters"
    )
    fields[4] = "owneraccount"
    broken_arn = ":".join(fields)

    code, message = _refusal(
        lambda: idp.tag_resource(ResourceArn=broken_arn, Tags={"stage": "refused"})
    )
    expected = f"Invalid user pool ARN: {broken_arn}"
    assert (code, message) == ("InvalidParameterException", expected), (
        f"tagging an ARN with a non-numeric account gave {code!r}: {message!r}"
    )

    untouched = idp.list_tags_for_resource(ResourceArn=pool_arn)["Tags"]
    assert untouched == {"sim2real": CHECK}, (
        f"pool tags after the refused call were {untouched!r}, expected only the creation tag"
    )

    idp.tag_resource(ResourceArn=pool_arn, Tags={"stage": "accepted"})
    tagged = idp.list_tags_for_resource(ResourceArn=pool_arn)["Tags"]
    assert tagged == {"sim2real": CHECK, "stage": "accepted"}, (
        f"pool tags after tagging its own ARN were {tagged!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
