"""list-tags-for-resource-arn-over-256-characters-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-tags-for-resource-arn-over-256-characters-rejected"
GROUP = "tagging"
SERVICES = ["stepfunctions"]

_ARN_MAX = 256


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


def _refusal(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ListTagsForResource refuses a 257-character resourceArn on its length alone, while a
    256-character one of no activity lists no tags and the activity's own ARN lists its tags.
    """
    sfn = ctx.client("stepfunctions")
    nonce = uuid.uuid4().hex
    expected = {"sim2real": CHECK, "batch": nonce}

    activity_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-tagarn-act-"),
        tags=[{"key": k, "value": v} for k, v in expected.items()],
    )["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity_arn),
                             "ActivityDoesNotExist"))

    listed = sfn.list_tags_for_resource(resourceArn=activity_arn)["tags"]
    got = {t["key"]: t["value"] for t in listed}
    assert got == expected, (
        f"the activity lists tag keys {sorted(got)!r}, expected {sorted(expected)!r}"
    )

    at_limit = activity_arn.ljust(_ARN_MAX, "x")
    too_long = activity_arn.ljust(_ARN_MAX + 1, "x")

    # An activity ARN naming no activity is answered with an empty tag list, not a not-found.
    unknown = sfn.list_tags_for_resource(resourceArn=at_limit)["tags"]
    assert unknown == [], f"a 256-character ARN of no activity listed {len(unknown)} tag(s)"

    code, message = _refusal(lambda: sfn.list_tags_for_resource(resourceArn=too_long))
    assert (code, message) == (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'resourceArn' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_ARN_MAX}",
    ), f"a 257-character resourceArn was refused with {code!r} / {message!r}"

    again = {t["key"]: t["value"] for t in
             sfn.list_tags_for_resource(resourceArn=activity_arn)["tags"]}
    assert again == expected, f"the activity's tag keys became {sorted(again)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
