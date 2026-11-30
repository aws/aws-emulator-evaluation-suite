"""untag-resource-tag-key-beyond-128-chars-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-tag-key-beyond-128-chars-rejected"
GROUP = "tagging"
SERVICES = ["appsync"]

_KEY_MAX = 128


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _length_violation(keys: list[str]) -> str:
    """The validation message naming the tag keys that broke the 1..128 length bound."""
    return (
        f"1 validation error detected: Value '[{', '.join(keys)}]' at 'removedTagKeys' failed to "
        "satisfy constraint: Member must satisfy constraint: [Member must have length less than "
        f"or equal to {_KEY_MAX}, Member must have length greater than or equal to 1]"
    )


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UntagResource takes tag keys of 1 to 128 characters: a 129-character or empty key is
    refused and removes nothing, while the 128-character key removes exactly that tag.
    """
    appsync = ctx.client("appsync")
    unchecked = ctx.client("appsync", config=Config(parameter_validation=False))

    longest = "k" + "y" * (_KEY_MAX - 1)
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-untag-"),
        authenticationType="AWS_IAM",
        tags={"sim2real": CHECK, longest: "at-limit", "keep": "stays"},
    )["graphqlApi"]
    api_id, arn = api["apiId"], api["arn"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    before = appsync.list_tags_for_resource(resourceArn=arn)["tags"]
    assert before == {"sim2real": CHECK, longest: "at-limit", "keep": "stays"}, (
        f"tags after create: {sorted(before)!r}"
    )

    code, message = _refusal(
        lambda: appsync.untag_resource(resourceArn=arn, tagKeys=[longest + "y"])
    )
    assert (code, message) == ("BadRequestException", _length_violation([longest + "y"])), (
        f"a {_KEY_MAX + 1}-character key answered {code!r}: {message!r}"
    )
    code, message = _refusal(lambda: unchecked.untag_resource(resourceArn=arn, tagKeys=[""]))
    assert (code, message) == ("BadRequestException", _length_violation([""])), (
        f"an empty key answered {code!r}: {message!r}"
    )

    unchanged = appsync.list_tags_for_resource(resourceArn=arn)["tags"]
    assert unchanged == before, f"refused untags changed the tags to {sorted(unchanged)!r}"

    appsync.untag_resource(resourceArn=arn, tagKeys=[longest])
    after = appsync.list_tags_for_resource(resourceArn=arn)["tags"]
    assert after == {"sim2real": CHECK, "keep": "stays"}, (
        f"tags after removing the {_KEY_MAX}-character key: {sorted(after)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
