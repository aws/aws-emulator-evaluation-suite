"""delete-activity-arn-over-256-chars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-activity-arn-over-256-chars-rejected"
GROUP = "activity-arn-length"
SERVICES = ["stepfunctions"]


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteActivity refuses an activity ARN longer than 256 characters and the activity survives;
    the same activity is then deleted by its real ARN and is no longer describable.
    """
    sfn = ctx.client("stepfunctions")
    name = ctx.unique_name("sim2real-sfn-delarn-")
    arn = sfn.create_activity(name=name, tags=[{"key": "sim2real", "value": CHECK}])["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=arn), "ActivityDoesNotExist"))

    too_long = arn + "z" * (257 - len(arn))
    got = _refusal(lambda: sfn.delete_activity(activityArn=too_long))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'activityArn' failed to satisfy "
        "constraint: Member must have length less than or equal to 256",
    )
    assert got == expected, f"a 257-character activity ARN gave {got!r}, expected {expected!r}"

    survivor = sfn.describe_activity(activityArn=arn)
    assert survivor["activityArn"] == arn and survivor["name"] == name, (
        f"after the refused delete the activity reads name={survivor.get('name')!r}"
    )

    sfn.delete_activity(activityArn=arn)
    got = _refusal(lambda: sfn.describe_activity(activityArn=arn))
    expected = ("ActivityDoesNotExist", f"Activity Does Not Exist: '{arn}'")
    assert got == expected, f"reading the activity after its delete gave {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
