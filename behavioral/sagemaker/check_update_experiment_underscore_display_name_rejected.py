"""update-experiment-underscore-display-name-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-experiment-underscore-display-name-rejected"
GROUP = "experiments"
SERVICES = ["sagemaker"]

_ARN = re.compile(r"^arn:aws[a-z-]*:sagemaker:[a-z0-9-]+:[0-9]{12}:experiment/(.+)$")


def _gone_ok(undo, *codes: str):
    """Cleanup that treats only the listed codes as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; an acceptance raises with what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was accepted, answering {got!r}")


def _settle(ctx, read, want, what: str):
    """Re-read until ``want(result)`` holds; raise with the last result when the wait runs out."""
    left = ctx.time_left()
    wait_budget_s = min(60.0, max(10.0, left - 30.0)) if left is not None else 60.0
    end = time.monotonic() + wait_budget_s
    while True:
        got = read()
        if want(got):
            return got
        if time.monotonic() > end:
            raise AssertionError(f"{what} never held within {wait_budget_s:.0f}s; last read {got!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateExperiment refuses a DisplayName with an underscore, which its name pattern excludes,
    and keeps the old display name; the hyphenated neighbour of the same name is applied.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_UpdateExperiment.html
    """
    sm = ctx.client("sagemaker")
    name = ctx.unique_name("sim2real-expbad-")

    created = sm.create_experiment(
        ExperimentName=name,
        DisplayName="first-label",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _gone_ok(lambda: sm.delete_experiment(ExperimentName=name), "ResourceNotFound")
    )
    arn = created["ExperimentArn"]
    m = _ARN.match(arn)
    assert m and m.group(1) == name, f"CreateExperiment answered an ARN of unexpected shape: {arn!r}"

    got = _refusal(lambda: sm.update_experiment(ExperimentName=name, DisplayName="second_label"))
    want = (
        "ValidationException",
        "1 validation error detected: Value 'second_label' at 'displayName' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: "
        "[a-zA-Z0-9](-*[a-zA-Z0-9]){0,119}",
    )
    assert got == want, f"the underscore display name was refused with {got!r}, expected {want!r}"

    kept = sm.describe_experiment(ExperimentName=name)
    assert kept["DisplayName"] == "first-label", (
        f"the refused update still changed DisplayName to {kept['DisplayName']!r}"
    )

    accepted = sm.update_experiment(ExperimentName=name, DisplayName="second-label")
    assert accepted["ExperimentArn"] == arn, (
        f"the hyphenated display name update answered {accepted['ExperimentArn']!r}, not {arn!r}"
    )
    applied = _settle(
        ctx,
        lambda: sm.describe_experiment(ExperimentName=name),
        lambda d: d.get("DisplayName") != "first-label",
        "the accepted display name update",
    )
    assert applied["DisplayName"] == "second-label", (
        f"the accepted update left DisplayName {applied['DisplayName']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
