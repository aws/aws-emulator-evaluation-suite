"""automation-failed-assertion-routes-to-its-on-failure-step-and-the-run-still-fails."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-failed-assertion-routes-to-its-on-failure-step-and-the-run-still-fails"
GROUP = "automation"
SERVICES = ["ssm"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_SETTLED = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithFailure"}
_STAGE = "blue"


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


def _flow() -> str:
    """Gate on a parameter's value; success marks one parameter, failure routes to a fallback."""
    return json.dumps(
        {
            "schemaVersion": "0.3",
            "parameters": {
                "Probe": {"type": "String"},
                "Expected": {"type": "String"},
                "OnMatch": {"type": "String"},
                "OnMismatch": {"type": "String"},
            },
            "mainSteps": [
                {
                    "name": "Gate",
                    "action": "aws:assertAwsResourceProperty",
                    "onFailure": "step:Fallback",
                    "nextStep": "MarkMatch",
                    "inputs": {
                        "Service": "ssm",
                        "Api": "GetParameter",
                        "Name": "{{Probe}}",
                        "PropertySelector": "$.Parameter.Value",
                        "DesiredValues": ["{{Expected}}"],
                    },
                },
                {
                    "name": "MarkMatch",
                    "action": "aws:executeAwsApi",
                    "isEnd": True,
                    "inputs": {
                        "Service": "ssm",
                        "Api": "PutParameter",
                        "Name": "{{OnMatch}}",
                        "Value": "matched",
                        "Type": "String",
                    },
                },
                {
                    "name": "Fallback",
                    "action": "aws:executeAwsApi",
                    "isEnd": True,
                    "inputs": {
                        "Service": "ssm",
                        "Api": "PutParameter",
                        "Name": "{{OnMismatch}}",
                        "Value": "fell-back",
                        "Type": "String",
                    },
                },
            ],
        }
    )


def _undo(fn, *gone: str) -> None:
    """Delete, treating only the resource's own not-found codes as already deleted."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in gone:
            raise


def _rejected(fn) -> tuple[str, str]:
    """(code, message) of a refused call; raises when the call succeeds."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _until(read, ok, label: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if ok(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: not reached within {budget_s:.0f}s, last {got!r}")
        time.sleep(2)


def _launch(ctx, ssm, flow: str, params: dict) -> tuple[dict, dict]:
    """Run the flow to a settled status; return the execution and its steps keyed by name."""
    exec_id = ssm.start_automation_execution(
        DocumentName=flow, Parameters={k: [v] for k, v in params.items()}
    )["AutomationExecutionId"]
    settled = _until(
        lambda: ssm.get_automation_execution(AutomationExecutionId=exec_id)[
            "AutomationExecution"
        ],
        lambda e: e["AutomationExecutionStatus"] in _SETTLED,
        f"run expecting {params['Expected']!r}",
        min(240.0, _wait_budget(ctx, 60)),
    )
    by_name = {}
    for page in ssm.get_paginator("describe_automation_step_executions").paginate(
        AutomationExecutionId=exec_id
    ):
        by_name.update({s["StepName"]: s for s in page["StepExecutions"]})
    return settled, by_name


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A failed assertion step with onFailure step:X runs X instead of its nextStep.

    The step stays critical by default, so the run ends Failed although the fallback succeeded;
    a matching value takes nextStep and the fallback never writes.
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-actions.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-action-assertAwsResourceProperty.html
    """
    ssm = ctx.client("ssm")
    probe = ctx.unique_name("sim2real-behav-autoroute-probe-")
    flow = ctx.unique_name("sim2real-behav-autoroute-doc-")
    marks = {
        key: ctx.unique_name(f"sim2real-behav-autoroute-{key}-")
        for key in ("match-a", "fallback-a", "match-b", "fallback-b")
    }

    ssm.put_parameter(Name=probe, Value=_STAGE, Type="String", Tags=_LABEL)
    ctx.on_cleanup(lambda: _undo(lambda: ssm.delete_parameter(Name=probe), "ParameterNotFound"))
    for mark in marks.values():
        # The flow writes these marks; each is removed even if an assertion fails first.
        ctx.on_cleanup(
            lambda m=mark: _undo(lambda: ssm.delete_parameter(Name=m), "ParameterNotFound")
        )

    ssm.create_document(
        Name=flow, Content=_flow(), DocumentType="Automation", DocumentFormat="JSON", Tags=_LABEL
    )
    ctx.on_cleanup(lambda: _undo(lambda: ssm.delete_document(Name=flow), "InvalidDocument"))
    _until(
        lambda: ssm.describe_document(Name=flow)["Document"]["Status"],
        lambda s: s == "Active",
        "flow document Active",
        120.0,
    )

    # Positive control: the value matches, so the gate passes and nextStep runs.
    passed, passed_steps = _launch(
        ctx,
        ssm,
        flow,
        {
            "Probe": probe,
            "Expected": _STAGE,
            "OnMatch": marks["match-a"],
            "OnMismatch": marks["fallback-a"],
        },
    )
    assert passed["AutomationExecutionStatus"] == "Success", (
        f"the matching run ended {passed['AutomationExecutionStatus']!r}: "
        f"{passed.get('FailureMessage')!r}"
    )
    passed_states = {name: step["StepStatus"] for name, step in passed_steps.items()}
    assert passed_states == {"Gate": "Success", "MarkMatch": "Success", "Fallback": "Pending"}, (
        f"the matching run reported step statuses {passed_states!r}"
    )
    assert ssm.get_parameter(Name=marks["match-a"])["Parameter"]["Value"] == "matched", (
        "nextStep did not write its mark on the matching run"
    )
    assert _rejected(lambda: ssm.get_parameter(Name=marks["fallback-a"])) == (
        "ParameterNotFound",
        "",
    ), "the fallback step wrote its mark although the gate passed"

    # Break one thing: the gate expects a value the parameter does not hold.
    wanted = "green"
    failed, failed_steps = _launch(
        ctx,
        ssm,
        flow,
        {
            "Probe": probe,
            "Expected": wanted,
            "OnMatch": marks["match-b"],
            "OnMismatch": marks["fallback-b"],
        },
    )
    failed_states = {name: step["StepStatus"] for name, step in failed_steps.items()}
    assert failed_states == {"Gate": "Failed", "MarkMatch": "Pending", "Fallback": "Success"}, (
        f"the mismatching run reported step statuses {failed_states!r}"
    )
    gate = failed_steps["Gate"]
    verdict = (
        f"Property value '{_STAGE}' from the API output is not in the desired values. "
        f"Desired values: ['{wanted}']."
    )
    assert (gate["StepStatus"], gate.get("FailureDetails")) == (
        "Failed",
        {
            "FailureStage": "Invocation",
            "FailureType": "Verification",
            "Details": {"VerificationErrorMessage": [verdict]},
        },
    ), f"the gate reported {gate['StepStatus']!r} with {gate.get('FailureDetails')!r}"
    assert ssm.get_parameter(Name=marks["fallback-b"])["Parameter"]["Value"] == "fell-back", (
        "the onFailure step did not write its mark"
    )
    assert _rejected(lambda: ssm.get_parameter(Name=marks["match-b"])) == (
        "ParameterNotFound",
        "",
    ), "nextStep ran although the gate failed"
    assert failed["AutomationExecutionStatus"] == "Failed", (
        "a failed critical step must fail the run even after its onFailure step succeeds, got "
        f"{failed['AutomationExecutionStatus']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
