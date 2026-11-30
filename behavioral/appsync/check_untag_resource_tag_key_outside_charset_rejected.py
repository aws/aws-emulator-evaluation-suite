"""untag-resource-tag-key-outside-charset-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-tag-key-outside-charset-rejected"
GROUP = "tagging-validation"
SERVICES = ["appsync"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UntagResource refuses a tag key holding '#', a character outside the tag-key set, and removes
    nothing; the same call naming a key inside the set then removes exactly that tag.
    """
    appsync = ctx.client("appsync")
    initial = {"sim2real": CHECK, "stage": "blue", "owner-team": "ledger"}
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-untag-"), authenticationType="API_KEY", tags=initial
    )["graphqlApi"]
    api_id, arn = api["apiId"], api["arn"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException")
    )

    before = appsync.list_tags_for_resource(resourceArn=arn)["tags"]
    assert before == initial, f"tags at create read back as {before!r}, expected {initial!r}"

    got = _refusal(lambda: appsync.untag_resource(resourceArn=arn, tagKeys=["stage#old"]))
    assert got == (
        "BadRequestException",
        "Tags can only contain letters, numbers, spaces, and the following special characters:"
        " _ . : / = + - @",
    ), (
        f"UntagResource with tag key 'stage#old' answered {got!r}"
    )

    after_refusal = appsync.list_tags_for_resource(resourceArn=arn)["tags"]
    assert after_refusal == initial, (
        f"tags after the refused untag are {after_refusal!r}, expected unchanged {initial!r}"
    )

    appsync.untag_resource(resourceArn=arn, tagKeys=["owner-team"])
    expected = {"sim2real": CHECK, "stage": "blue"}
    final = appsync.list_tags_for_resource(resourceArn=arn)["tags"]
    assert final == expected, f"tags after untagging 'owner-team' are {final!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
