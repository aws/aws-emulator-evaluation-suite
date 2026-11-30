"""tag-resource-value-over-256-chars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-value-over-256-chars-rejected"
GROUP = "tag-value-length-bound"
SERVICES = ["cognito-idp"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _ignore_gone(undo, *gone_codes):
    """A cleanup that runs ``undo`` and tolerates only the listed not-found codes."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TagResource refuses a 257-character tag value on a user pool and stores nothing,
    while a 256-character value and an empty value are both stored as sent.
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-tagval-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id, pool_arn = pool["Id"], pool["Arn"]
    ctx.on_cleanup(
        _ignore_gone(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )

    got = _refusal(
        lambda: idp.tag_resource(
            ResourceArn=pool_arn, Tags={"long-note": "n" * 257}
        )
    )
    assert got == (
        "InvalidParameterException",
        f"1 validation error detected: Value '{{long-note={'n' * 257}}}' at 'tags' failed to "
        "satisfy constraint: Map value must satisfy constraint: [Member must have length less "
        "than or equal to 256, Member must have length greater than or equal to 0]",
    ), (
        f"a 257-character tag value answered {got!r}"
    )
    held = idp.list_tags_for_resource(ResourceArn=pool_arn).get("Tags", {})
    assert held == {"sim2real": CHECK}, (
        f"the refused TagResource changed the pool's tags to {held!r}"
    )

    idp.tag_resource(ResourceArn=pool_arn, Tags={"long-note": "n" * 256, "blank": ""})
    held = idp.list_tags_for_resource(ResourceArn=pool_arn).get("Tags", {})
    assert held == {"sim2real": CHECK, "long-note": "n" * 256, "blank": ""}, (
        f"after tagging with 256-character and empty values the pool holds "
        f"{ {k: len(v) for k, v in held.items()}!r} (key: value length)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
