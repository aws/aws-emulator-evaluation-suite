"""tag-resource-tag-key-over-128-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-tag-key-over-128-characters-rejected"
GROUP = "validation"
SERVICES = ["cognito-idp"]

_KEY_MAX = 128


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_pool(idp, pool_id):
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResource on a user pool stores a 128-character tag key and refuses a 129-character one.

    The refused key never reaches the pool's tag set, while the accepted one is listed beside it.
    """
    idp = ctx.client("cognito-idp")
    created = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-tagkey-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id, pool_arn = created["Id"], created["Arn"]
    ctx.on_cleanup(lambda pid=pool_id: _drop_pool(idp, pid))

    at_limit = "k" * (_KEY_MAX - 1) + "Z"
    idp.tag_resource(ResourceArn=pool_arn, Tags={at_limit: "edge"})

    over_limit = "q" * _KEY_MAX + "Z"
    got = _refusal(lambda: idp.tag_resource(ResourceArn=pool_arn, Tags={over_limit: "past"}))
    want = (
        "InvalidParameterException",
        f"1 validation error detected: Value '{{{over_limit}=past}}' at 'tags' failed to satisfy "
        "constraint: Map keys must satisfy constraint: [Member must have length less than or "
        "equal to 128, Member must have length greater than or equal to 1]",
    )
    assert got == want, f"a {len(over_limit)}-character tag key gave {got!r}, expected {want!r}"

    stored = idp.list_tags_for_resource(ResourceArn=pool_arn)["Tags"]
    expected = {"sim2real": CHECK, at_limit: "edge"}
    assert stored == expected, (
        f"pool tags after the refusal: {sorted((len(k), v) for k, v in stored.items())!r}, "
        f"expected keys of length {sorted(len(k) for k in expected)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
