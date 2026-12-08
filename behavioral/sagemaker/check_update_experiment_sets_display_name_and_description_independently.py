"""update-experiment-sets-display-name-and-description-independently."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-experiment-sets-display-name-and-description-independently"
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


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateExperiment answers the experiment's own ARN and sets a DisplayName and Description that
    DescribeExperiment then serves; a later update naming only Description keeps the DisplayName,
    and one naming only DisplayName keeps the Description.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_UpdateExperiment.html
    """
    sm = ctx.client("sagemaker")
    name = ctx.unique_name("sim2real-expupd-")

    created = sm.create_experiment(
        ExperimentName=name,
        DisplayName="baseline-run",
        Description="initial notes",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _gone_ok(lambda: sm.delete_experiment(ExperimentName=name), "ResourceNotFound")
    )
    arn = created["ExperimentArn"]
    m = _ARN.match(arn)
    assert m and m.group(1) == name, f"CreateExperiment answered an ARN of unexpected shape: {arn!r}"

    updated = sm.update_experiment(
        ExperimentName=name, DisplayName="tuned-run", Description="revised notes"
    )
    assert updated["ExperimentArn"] == arn, (
        f"UpdateExperiment answered {updated['ExperimentArn']!r}, not the experiment's own ARN"
    )

    after = _settle(
        ctx,
        lambda: sm.describe_experiment(ExperimentName=name),
        lambda d: d.get("DisplayName") == "tuned-run",
        "the new display name",
    )
    assert after["ExperimentName"] == name, (
        f"the update moved ExperimentName to {after['ExperimentName']!r}"
    )
    assert after["ExperimentArn"] == arn, f"DescribeExperiment ARN is {after['ExperimentArn']!r}"
    assert after.get("Description") == "revised notes", (
        f"DescribeExperiment serves description {after.get('Description')!r}, expected 'revised notes'"
    )
    assert after["LastModifiedTime"] >= after["CreationTime"], (
        f"LastModifiedTime {after['LastModifiedTime']!r} precedes CreationTime "
        f"{after['CreationTime']!r}"
    )

    again = sm.update_experiment(ExperimentName=name, Description="final notes")
    assert again["ExperimentArn"] == arn, (
        f"the description-only UpdateExperiment answered {again['ExperimentArn']!r}"
    )
    final = _settle(
        ctx,
        lambda: sm.describe_experiment(ExperimentName=name),
        lambda d: d.get("Description") == "final notes",
        "the second description",
    )
    assert final["DisplayName"] == "tuned-run", (
        f"an update that sent no DisplayName changed it to {final['DisplayName']!r}"
    )

    third = sm.update_experiment(ExperimentName=name, DisplayName="tuned-again")
    assert third["ExperimentArn"] == arn, (
        f"the display-name-only UpdateExperiment answered {third['ExperimentArn']!r}"
    )
    last = _settle(
        ctx,
        lambda: sm.describe_experiment(ExperimentName=name),
        lambda d: d.get("DisplayName") == "tuned-again",
        "the third display name",
    )
    assert last.get("Description") == "final notes", (
        f"an update that sent no Description changed it to {last.get('Description')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
