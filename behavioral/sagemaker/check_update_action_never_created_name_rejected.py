"""update-action-never-created-name-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-action-never-created-name-rejected"
GROUP = "lineage"
SERVICES = ["sagemaker"]

_ACTION_ARN = re.compile(r"^(arn:aws[a-z\-]*:sagemaker:[a-z0-9\-]+:(\d{12}):action/)(.+)$")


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


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _wait_for(ctx, read, done, what: str):
    """Re-read until ``done(value)`` holds, within the check's remaining time; raise otherwise."""
    left = ctx.time_left() or 120.0
    deadline = time.monotonic() + max(10.0, min(120.0, left - 30.0))
    delay = 0.5
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}; last read was {value!r}")
        time.sleep(delay)
        delay = min(2.0, delay * 2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateAction on a name no action was created under is refused as not found and creates
    nothing, while the same update on the neighbouring created action succeeds.
    """
    sm = ctx.client("sagemaker")
    name = ctx.unique_name("sim2real-upd-miss-")
    absent = f"{name}-absent"

    created = sm.create_action(
        ActionName=name,
        Source={"SourceUri": f"s3://{name}-src/job"},
        ActionType="Training",
        Status="InProgress",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=name: sm.delete_action(ActionName=n), "ResourceNotFound"))
    m = _ACTION_ARN.match(created["ActionArn"])
    assert m and m.group(2) == ctx.account and m.group(3) == name, (
        f"CreateAction returned an ARN not of the form arn:<partition>:sagemaker:<region>:"
        f"<this account>:action/<name>: {created['ActionArn']!r}"
    )
    absent_arn = f"{m.group(1)}{absent}"

    # The same update on a name never created is refused; it must not create the action.
    ctx.on_cleanup(_teardown(lambda: sm.delete_action(ActionName=absent), "ResourceNotFound"))
    code, message = _refusal(lambda: sm.update_action(ActionName=absent, Status="Completed"))
    assert (code, message) == ("ResourceNotFound", f"Action '{absent_arn}' does not exist."), (
        f"UpdateAction on a never-created name gave code {code!r} and message {message!r}"
    )
    code, message = _refusal(lambda: sm.describe_action(ActionName=absent))
    assert (code, message) == ("ResourceNotFound", f"Action '{absent_arn}' does not exist."), (
        f"after the refused update, describing that name gave code {code!r} and message "
        f"{message!r}"
    )

    # The legal neighbour: the identical update on the created action succeeds.
    updated = sm.update_action(ActionName=name, Status="Completed")
    assert updated["ActionArn"] == created["ActionArn"], (
        "UpdateAction on the created action returned an ARN other than the created one"
    )
    after = _wait_for(
        ctx,
        lambda: sm.describe_action(ActionName=name),
        lambda d: d.get("Status") == "Completed",
        "the created action never showed the status the update set",
    )
    assert after["ActionArn"] == created["ActionArn"], "DescribeAction returned another ARN"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
