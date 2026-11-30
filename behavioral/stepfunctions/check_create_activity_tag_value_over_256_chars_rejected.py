"""create-activity-tag-value-over-256-chars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-activity-tag-value-over-256-chars-rejected"
GROUP = "activity-tag-length"
SERVICES = ["stepfunctions"]

_KEY = "payload-note"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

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
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _activity_arn(ctx, name: str) -> str:
    return f"arn:aws:states:{ctx.region}:{ctx.account}:activity:{name}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateActivity refuses a tag value of 257 characters and creates nothing, while a value
    of exactly 256 characters is stored and read back unchanged.
    """
    sfn = ctx.client("stepfunctions")
    refused_name = ctx.unique_name("sim2real-sfn-tagv-no-")
    kept_name = ctx.unique_name("sim2real-sfn-tagv-ok-")
    refused_arn = _activity_arn(ctx, refused_name)
    # Registered before the create, so an over-permissive accept still gets deleted.
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=refused_arn), "ActivityDoesNotExist"))

    over = "v" * 257
    got = _refusal(
        lambda: sfn.create_activity(
            name=refused_name, tags=[{"key": "sim2real", "value": CHECK}, {"key": _KEY, "value": over}]
        )
    )
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at 'tags.2.member.value' failed to satisfy "
        "constraint: Member must have length less than or equal to 256",
    )
    assert got == expected, f"a 257-character tag value gave {got!r}, expected {expected!r}"

    got = _refusal(lambda: sfn.describe_activity(activityArn=refused_arn))
    expected = ("ActivityDoesNotExist", f"Activity Does Not Exist: '{refused_arn}'")
    assert got == expected, f"the refused create left a readable activity: {got!r}, expected {expected!r}"

    at_limit = "w" * 256
    kept_arn = sfn.create_activity(
        name=kept_name, tags=[{"key": "sim2real", "value": CHECK}, {"key": _KEY, "value": at_limit}]
    )["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=kept_arn), "ActivityDoesNotExist"))
    assert kept_arn == _activity_arn(ctx, kept_name), (
        f"activity ARN has an unexpected form (length {len(kept_arn)}), expected the region/account/name form"
    )

    stored = {t["key"]: t["value"] for t in sfn.list_tags_for_resource(resourceArn=kept_arn)["tags"]}
    assert stored == {"sim2real": CHECK, _KEY: at_limit}, (
        f"tags read back as {[(k, len(v)) for k, v in stored.items()]!r} (key, value length), "
        f"expected sim2real and a 256-character {_KEY!r}"
    )
    assert sfn.describe_activity(activityArn=kept_arn)["name"] == kept_name, "the at-limit activity is not describable"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
