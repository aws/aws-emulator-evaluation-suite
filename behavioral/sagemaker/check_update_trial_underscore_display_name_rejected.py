"""update-trial-underscore-display-name-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-trial-underscore-display-name-rejected"
GROUP = "experiments"
SERVICES = ["sagemaker"]

_PATTERN = "[a-zA-Z0-9](-*[a-zA-Z0-9]){0,119}"


def _gone_ok(undo):
    """Run ``undo``; only ResourceNotFound counts as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFound":
                raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an accepted call fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {got!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateTrial refuses a DisplayName with an underscore, which the name pattern excludes,
    and leaves the display name as it was; the hyphenated neighbour is then accepted.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_UpdateTrial.html
    """
    sm = ctx.client("sagemaker")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    experiment = ctx.unique_name("sim2real-utr-exp")
    sm.create_experiment(ExperimentName=experiment, Tags=tag)
    ctx.on_cleanup(_gone_ok(lambda: sm.delete_experiment(ExperimentName=experiment)))
    trial = ctx.unique_name("sim2real-utr-trial")
    sm.create_trial(TrialName=trial, ExperimentName=experiment, DisplayName="first-label", Tags=tag)
    ctx.on_cleanup(_gone_ok(lambda: sm.delete_trial(TrialName=trial)))

    got = _refused(lambda: sm.update_trial(TrialName=trial, DisplayName="second_label"))
    want = (
        "ValidationException",
        "1 validation error detected: Value 'second_label' at 'displayName' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: {_PATTERN}",
    )
    assert got == want, f"UpdateTrial with an underscore in DisplayName answered {got!r}"

    kept = sm.describe_trial(TrialName=trial)["DisplayName"]
    assert kept == "first-label", f"the refused update still changed DisplayName to {kept!r}"

    sm.update_trial(TrialName=trial, DisplayName="second-label")
    shown = sm.describe_trial(TrialName=trial)["DisplayName"]
    assert shown == "second-label", (
        f"the hyphenated neighbour 'second-label' was accepted but DisplayName reads {shown!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
