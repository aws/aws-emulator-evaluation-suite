"""list-pipeline-executions-reports-fail-step-run-as-failed."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-pipeline-executions-reports-fail-step-run-as-failed"
GROUP = "pipelines-execution-status"
SERVICES = ["sagemaker"]

_GATE = "Mode"
_HALT = "halt"
_TERMINAL = ("Succeeded", "Failed", "Stopped")


def _gone(undo, *codes: str):
    """A cleanup running ``undo()``; only the resource's own not-found ``codes`` are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _role(ctx) -> str:
    """A role SageMaker may assume; a Condition and a Fail step need no permissions of it."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-lpe-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sagemaker.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _pipeline(ctx, sm, role_arn: str, marker: str) -> str:
    """A pipeline that halts in a Fail step when Mode is 'halt' and otherwise ends cleanly."""
    name = ctx.unique_name("sim2real-lpe-pl-")
    definition = json.dumps({
        "Version": "2020-12-01",
        "Parameters": [{"Name": _GATE, "Type": "String", "DefaultValue": "proceed"}],
        "Steps": [{
            "Name": "Gatekeeper",
            "Type": "Condition",
            "Arguments": {
                "Conditions": [{
                    "Type": "Equals", "LeftValue": {"Get": f"Parameters.{_GATE}"},
                    "RightValue": _HALT,
                }],
                "IfSteps": [{
                    "Name": "Halt", "Type": "Fail", "Arguments": {"ErrorMessage": marker},
                }],
                "ElseSteps": [],
            },
        }],
    })
    for attempt in range(8):
        try:
            sm.create_pipeline(
                PipelineName=name, PipelineDefinition=definition, RoleArn=role_arn,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            # A role IAM has not yet propagated to SageMaker is refused as not assumable.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(_gone(lambda: sm.delete_pipeline(PipelineName=name), "ResourceNotFound"))
    return name


def _start(ctx, sm, pipeline: str, mode: str, label: str) -> str:
    arn = sm.start_pipeline_execution(
        PipelineName=pipeline, PipelineExecutionDisplayName=label,
        PipelineParameters=[{"Name": _GATE, "Value": mode}],
    )["PipelineExecutionArn"]
    ctx.on_cleanup(lambda: _end(sm, arn))
    return arn


def _end(sm, arn: str) -> None:
    """Stop an execution that is still running and wait for it to end."""
    if _status(sm, arn) not in _TERMINAL:
        sm.stop_pipeline_execution(PipelineExecutionArn=arn)
        _wait(sm, [arn], 120)


def _status(sm, arn: str) -> str:
    return sm.describe_pipeline_execution(PipelineExecutionArn=arn)["PipelineExecutionStatus"]


def _wait(sm, arns: list, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    pending = list(arns)
    while True:
        pending = [a for a in pending if _status(sm, a) not in _TERMINAL]
        if not pending:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(pending)} execution(s) still running after {budget_s}s")
        time.sleep(2)


def _listed(sm, pipeline: str) -> dict:
    """ListPipelineExecutions summaries of ``pipeline``, by execution ARN, across every page."""
    found: dict = {}
    for page in sm.get_paginator("list_pipeline_executions").paginate(PipelineName=pipeline):
        for summary in page["PipelineExecutionSummaries"]:
            found[summary["PipelineExecutionArn"]] = summary
    return found


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListPipelineExecutions reports an execution that ends in a Fail step as Failed, while a twin
    execution of the same pipeline that takes the other branch is listed as Succeeded.
    """
    sm = ctx.client("sagemaker")
    marker = ctx.unique_name("halted-by-gate-")
    pipeline = _pipeline(ctx, sm, _role(ctx), marker)

    halted = _start(ctx, sm, pipeline, _HALT, "halted-run")
    passed = _start(ctx, sm, pipeline, "proceed", "passed-run")
    form = rf"arn:aws:sagemaker:{ctx.region}:{ctx.account}:pipeline/{pipeline}/execution/[a-z0-9]+"
    for which, arn in (("halted", halted), ("passed", passed)):
        assert re.fullmatch(form, arn), f"the {which} execution ARN has an unexpected form ({len(arn)} chars)"
    _wait(sm, [halted, passed], 240)

    listed = _listed(sm, pipeline)
    assert set(listed) == {halted, passed}, (
        f"the pipeline's listing must hold exactly its two executions, got {len(listed)} entries"
    )
    got = {
        "halted": listed[halted]["PipelineExecutionStatus"],
        "passed": listed[passed]["PipelineExecutionStatus"],
    }
    assert got == {"halted": "Failed", "passed": "Succeeded"}, (
        f"expected the Fail-step run Failed and its twin Succeeded, got {got!r}"
    )
    names = {listed[halted].get("PipelineExecutionDisplayName"),
             listed[passed].get("PipelineExecutionDisplayName")}
    assert names == {"halted-run", "passed-run"}, f"listed display names are {sorted(names)!r}"
    reason = listed[halted].get("PipelineExecutionFailureReason")
    assert reason == "Step failure: One or multiple steps failed.", (
        f"the Failed summary must give the step-failure reason, got {reason!r}"
    )
    assert "PipelineExecutionFailureReason" not in listed[passed], (
        f"the Succeeded summary carries a failure reason: "
        f"{listed[passed]['PipelineExecutionFailureReason']!r}"
    )

    described = _status(sm, halted)
    assert described == "Failed", f"DescribePipelineExecution reports the halted run {described!r}"
    steps = sm.list_pipeline_execution_steps(PipelineExecutionArn=halted)["PipelineExecutionSteps"]
    halt = [s for s in steps if s["StepName"] == "Halt"]
    assert len(halt) == 1 and halt[0]["StepStatus"] == "Failed", (
        f"the halted run must show its Fail step Failed, got "
        f"{[(s['StepName'], s['StepStatus']) for s in steps]!r}"
    )
    assert halt[0]["Metadata"]["Fail"]["ErrorMessage"] == marker, (
        f"the Fail step's message must be the declared one, got {halt[0]['Metadata']['Fail']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
