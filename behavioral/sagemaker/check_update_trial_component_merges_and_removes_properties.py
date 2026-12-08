"""update-trial-component-merges-and-removes-properties."""
from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-trial-component-merges-and-removes-properties"
GROUP = "experiments"
SERVICES = ["sagemaker"]

_COMPONENT_ARN = re.compile(
    r"^arn:aws[a-z-]*:sagemaker:[a-z0-9-]+:\d{12}:experiment-trial-component/"
)


def _gone_ok(undo):
    """Run ``undo``; only ResourceNotFound counts as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFound":
                raise

    return run_undo


def _settled(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; raise naming the last value when ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not observed within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _artifact_values(artifacts) -> dict[str, str]:
    return {k: v["Value"] for k, v in (artifacts or {}).items()}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateTrialComponent merges Parameters and artifacts by key and drops keys named in
    *ToRemove; omitted names and times are kept but an omitted Status is cleared on read-back.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_UpdateTrialComponent.html
    """
    sm = ctx.client("sagemaker")
    left = ctx.time_left()
    budget = max(30.0, min(120.0, left - 60.0)) if left is not None else 120.0

    now = datetime.now(timezone.utc).replace(microsecond=0)
    started = now - timedelta(minutes=10)
    ended = now - timedelta(minutes=1)
    name = ctx.unique_name("sim2real-utc-tc")
    created = sm.create_trial_component(
        TrialComponentName=name,
        DisplayName="prep-stage",
        Status={"PrimaryStatus": "InProgress"},
        StartTime=started,
        Parameters={"learning-rate": {"NumberValue": 0.5}, "optimizer": {"StringValue": "sgd"}},
        InputArtifacts={"train": {"MediaType": "text/csv", "Value": "dataset/train-v1"}},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TrialComponentArn"]
    ctx.on_cleanup(_gone_ok(lambda: sm.delete_trial_component(TrialComponentName=name)))
    assert _COMPONENT_ARN.match(created) and created.endswith(f"/{name}"), (
        f"CreateTrialComponent returned ARN of shape {created!r}"
    )
    first = sm.describe_trial_component(TrialComponentName=name)
    assert first.get("Status") == {"PrimaryStatus": "InProgress"}, (
        f"CreateTrialComponent stored Status {first.get('Status')!r}; keys {sorted(first)!r}"
    )

    merged = sm.update_trial_component(
        TrialComponentName=name,
        Parameters={"learning-rate": {"NumberValue": 0.25}, "epochs": {"NumberValue": 3.0}},
        OutputArtifacts={"model": {"MediaType": "application/octet-stream", "Value": "models/m1"}},
    )["TrialComponentArn"]
    assert merged == created, f"UpdateTrialComponent returned {merged!r}, not the component's ARN"
    want_params = {
        "learning-rate": {"NumberValue": 0.25},
        "optimizer": {"StringValue": "sgd"},
        "epochs": {"NumberValue": 3.0},
    }
    mid = _settled(
        lambda: sm.describe_trial_component(TrialComponentName=name),
        lambda d: d.get("Parameters") == want_params,
        "Parameters merged by key", budget,
    )
    assert _artifact_values(mid.get("InputArtifacts")) == {"train": "dataset/train-v1"}, (
        f"an update without InputArtifacts changed them to {mid.get('InputArtifacts')!r}"
    )
    assert _artifact_values(mid.get("OutputArtifacts")) == {"model": "models/m1"}, (
        f"OutputArtifacts after the merge were {mid.get('OutputArtifacts')!r}"
    )
    # An update that omits Status clears the stored Status, unlike the other omitted members.
    assert "Status" not in mid, f"an update without Status left Status {mid['Status']!r}"
    assert mid["StartTime"] == started, f"an update without StartTime left {mid.get('StartTime')!r}"
    assert mid["DisplayName"] == "prep-stage", f"DisplayName became {mid.get('DisplayName')!r}"

    final_arn = sm.update_trial_component(
        TrialComponentName=name,
        DisplayName="prep-stage-done",
        Status={"PrimaryStatus": "Completed", "Message": "finished cleanly"},
        EndTime=ended,
        ParametersToRemove=["optimizer"],
        InputArtifactsToRemove=["train"],
    )["TrialComponentArn"]
    assert final_arn == created, f"the second update returned {final_arn!r}"
    done = _settled(
        lambda: sm.describe_trial_component(TrialComponentName=name),
        lambda d: d.get("Status", {}).get("PrimaryStatus") == "Completed",
        "Status Completed", budget,
    )
    assert done["Parameters"] == {
        "learning-rate": {"NumberValue": 0.25}, "epochs": {"NumberValue": 3.0}
    }, f"after removing 'optimizer' the Parameters were {done.get('Parameters')!r}"
    assert not done.get("InputArtifacts"), (
        f"InputArtifactsToRemove left InputArtifacts {done.get('InputArtifacts')!r}"
    )
    assert _artifact_values(done.get("OutputArtifacts")) == {"model": "models/m1"}, (
        f"OutputArtifacts after the second update were {done.get('OutputArtifacts')!r}"
    )
    assert done["Status"] == {"PrimaryStatus": "Completed", "Message": "finished cleanly"}, (
        f"Status read back as {done['Status']!r}"
    )
    assert done["DisplayName"] == "prep-stage-done", f"DisplayName was {done.get('DisplayName')!r}"
    assert done["StartTime"] == started, (
        f"StartTime read back {done.get('StartTime')!r}, set {started!r}"
    )
    assert done["EndTime"] == ended, f"EndTime read back {done.get('EndTime')!r}, set {ended!r}"
    assert done["TrialComponentName"] == name, f"name changed to {done['TrialComponentName']!r}"
    assert done["CreationTime"] == first["CreationTime"], (
        f"CreationTime moved from {first['CreationTime']!r} to {done['CreationTime']!r}"
    )
    assert done["LastModifiedTime"] >= mid["LastModifiedTime"], (
        f"LastModifiedTime went back from {mid['LastModifiedTime']!r} "
        f"to {done['LastModifiedTime']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
