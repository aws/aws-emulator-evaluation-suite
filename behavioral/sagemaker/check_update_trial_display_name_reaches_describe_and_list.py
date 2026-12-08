"""update-trial-display-name-reaches-describe-and-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-trial-display-name-reaches-describe-and-list"
GROUP = "experiments"
SERVICES = ["sagemaker"]

_TRIAL_ARN = re.compile(r"^arn:aws[a-z-]*:sagemaker:[a-z0-9-]+:\d{12}:experiment-trial/")


def _gone_ok(undo):
    """Run ``undo``; only ResourceNotFound counts as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFound":
                raise

    return run_undo


def _wait_for(read, done, what: str, budget_s: float):
    """Poll ``read`` until ``done`` accepts its value; raise with the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s:.0f}s; last saw {value!r}")
        time.sleep(2)


def _listed_display_names(sm, experiment: str) -> dict[str, str]:
    names: dict[str, str] = {}
    for page in sm.get_paginator("list_trials").paginate(ExperimentName=experiment):
        for row in page["TrialSummaries"]:
            names[row["TrialName"]] = row.get("DisplayName")
    return names


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateTrial returns the trial's own ARN and replaces only its DisplayName: DescribeTrial and
    ListTrials then show the new display name while the name, experiment and sibling stay as made.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_UpdateTrial.html
    """
    sm = ctx.client("sagemaker")
    left = ctx.time_left()
    budget = max(30.0, min(120.0, left - 60.0)) if left is not None else 120.0
    tag = [{"Key": "sim2real", "Value": CHECK}]

    experiment = ctx.unique_name("sim2real-ut-exp")
    sm.create_experiment(ExperimentName=experiment, Tags=tag)
    ctx.on_cleanup(_gone_ok(lambda: sm.delete_experiment(ExperimentName=experiment)))

    trial = ctx.unique_name("sim2real-ut-trial")
    created = sm.create_trial(
        TrialName=trial, ExperimentName=experiment, DisplayName="baseline-run", Tags=tag
    )["TrialArn"]
    ctx.on_cleanup(_gone_ok(lambda: sm.delete_trial(TrialName=trial)))
    assert _TRIAL_ARN.match(created) and created.endswith(f"/{trial}"), (
        f"CreateTrial returned ARN of shape {created!r}"
    )
    sibling = ctx.unique_name("sim2real-ut-sib")
    sm.create_trial(
        TrialName=sibling, ExperimentName=experiment, DisplayName="sibling-run", Tags=tag
    )
    ctx.on_cleanup(_gone_ok(lambda: sm.delete_trial(TrialName=sibling)))

    before = sm.describe_trial(TrialName=trial)
    assert before["DisplayName"] == "baseline-run", (
        f"DescribeTrial echoed DisplayName {before.get('DisplayName')!r}, expected 'baseline-run'"
    )

    updated = sm.update_trial(TrialName=trial, DisplayName="tuned-run-2")["TrialArn"]
    assert updated == created, f"UpdateTrial returned {updated!r}, not the ARN CreateTrial returned"

    after = _wait_for(
        lambda: sm.describe_trial(TrialName=trial),
        lambda d: d.get("DisplayName") == "tuned-run-2",
        "DescribeTrial showing DisplayName 'tuned-run-2'", budget,
    )
    assert after["TrialName"] == trial, f"the update renamed the trial to {after['TrialName']!r}"
    assert after["TrialArn"] == created, f"DescribeTrial ARN changed to {after['TrialArn']!r}"
    assert after["ExperimentName"] == experiment, (
        f"the trial moved to experiment {after.get('ExperimentName')!r}"
    )
    assert after["CreationTime"] == before["CreationTime"], (
        f"CreationTime moved from {before['CreationTime']!r} to {after['CreationTime']!r}"
    )
    assert after["LastModifiedTime"] >= before["LastModifiedTime"], (
        f"LastModifiedTime went back from {before['LastModifiedTime']!r} "
        f"to {after['LastModifiedTime']!r}"
    )

    listed = _wait_for(
        lambda: _listed_display_names(sm, experiment),
        lambda m: m.get(trial) == "tuned-run-2" and sibling in m,
        "ListTrials showing the updated display name", budget,
    )
    assert listed == {trial: "tuned-run-2", sibling: "sibling-run"}, (
        f"ListTrials under the experiment returned display names {listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
