"""retry-pipeline-execution-rejects-succeeded-execution."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "retry-pipeline-execution-rejects-succeeded-execution"
GROUP = "state-machine"
SERVICES = ["sagemaker"]

_GUARD_STEP = "GateCheck"
_STOP_STEP = "StopHere"
#: Bounded wait for a pipeline with no compute to reach a terminal status.
_RUN_BUDGET_S = 180.0
#: Bounded window for a new execution role to become usable by SageMaker.
_ROLE_READY_S = 120.0
_TERMINAL = ("Succeeded", "Failed", "Stopped")
#: The refusal's fixed text either side of the execution ARN it names.
_REFUSAL_HEAD = "Pipeline execution with ARN "
_REFUSAL_TAIL = (
    " status 'Succeeded'. Only pipelines with 'Failed', 'Stopped', or 'CompletedWithFailures' "
    "status can be retried."
)


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RetryPipelineExecution refuses an execution that already succeeded with ValidationException,
    leaving it Succeeded with its steps unchanged, while the same call on a failed execution of the
    same pipeline is accepted and runs that execution's failed step again."""
    sm = ctx.client("sagemaker")
    role_arn = _execution_role(ctx)
    pipeline = _make_pipeline(ctx, sm, role_arn)

    ok_arn = _start(sm, pipeline, "go")
    _assert_execution_arn(ctx, role_arn, pipeline, ok_arn)
    bad_arn = _start(sm, pipeline, "halt")
    _assert_execution_arn(ctx, role_arn, pipeline, bad_arn)
    assert bad_arn != ok_arn, "two StartPipelineExecution calls must mint distinct executions"
    ok_run = _await_end(ctx, sm, ok_arn)
    bad_run = _await_end(ctx, sm, bad_arn)
    assert ok_run["PipelineExecutionStatus"] == "Succeeded", (
        f"with Mode='go' the condition takes its empty branch, so the execution must succeed; "
        f"got {ok_run['PipelineExecutionStatus']!r}, FailureReason={ok_run.get('FailureReason')!r}"
    )
    assert bad_run["PipelineExecutionStatus"] == "Failed", (
        f"with Mode='halt' the Fail step runs, so the execution must fail; got "
        f"{bad_run['PipelineExecutionStatus']!r}"
    )
    ok_steps_before = _step_view(sm, ok_arn)
    assert ok_steps_before == [(_GUARD_STEP, "Succeeded")], (
        f"the succeeded execution must have run only {_GUARD_STEP!r}; got {ok_steps_before!r}"
    )

    # The refusal: a succeeded execution has no failed step to retry.
    code, message = _refusal(lambda: sm.retry_pipeline_execution(
        PipelineExecutionArn=ok_arn, ClientRequestToken=_token(ctx, "ok")))
    assert code == "ValidationException", (
        f"retrying a succeeded execution must be refused with ValidationException; got {code!r}"
    )
    assert message.startswith(_REFUSAL_HEAD) and message.endswith(_REFUSAL_TAIL), (
        f"the refusal must name the execution, its 'Succeeded' status and the retryable "
        f"statuses; got {message!r}"
    )
    assert ok_arn.rsplit("/", 1)[-1] in message[len(_REFUSAL_HEAD):-len(_REFUSAL_TAIL)], (
        "the refusal must name the execution it refused by its execution id"
    )

    # Effect absent: the refused execution is still Succeeded with the same single step.
    after = sm.describe_pipeline_execution(PipelineExecutionArn=ok_arn)
    assert after["PipelineExecutionStatus"] == "Succeeded", (
        f"a refused retry must leave the execution Succeeded; got "
        f"{after['PipelineExecutionStatus']!r}"
    )
    ok_steps_after = _step_view(sm, ok_arn)
    assert ok_steps_after == ok_steps_before, (
        f"a refused retry must not run any step again: before {ok_steps_before!r}, after "
        f"{ok_steps_after!r}"
    )

    # Positive control: the failed execution of the same pipeline is accepted for retry.
    before_retry = sm.describe_pipeline_execution(PipelineExecutionArn=bad_arn)
    stop_before = _stop_runs(sm, bad_arn)
    assert len(stop_before) == 1 and stop_before[0]["StepStatus"] == "Failed", (
        f"the failed execution must hold one failed {_STOP_STEP!r} run; got "
        f"{[(r['StepStatus'], r.get('EndTime')) for r in stop_before]!r}"
    )
    resp = sm.retry_pipeline_execution(
        PipelineExecutionArn=bad_arn, ClientRequestToken=_token(ctx, "bad"))
    assert resp["PipelineExecutionArn"] == bad_arn, (
        f"a retry resumes the same execution, so it must return that execution's ARN; got "
        f"{resp['PipelineExecutionArn']!r}"
    )
    retried = _await_end(ctx, sm, bad_arn, since=before_retry["LastModifiedTime"])
    assert retried["PipelineExecutionStatus"] == "Failed", (
        f"the retried execution runs the same Fail step again, so it must end Failed; got "
        f"{retried['PipelineExecutionStatus']!r}"
    )
    first_end = stop_before[0]["EndTime"]
    stop_after = _stop_runs(sm, bad_arn)
    rerun = [r for r in stop_after if r["StepStatus"] == "Failed" and r["StartTime"] >= first_end]
    assert rerun, (
        f"the retry must run {_STOP_STEP!r} again, starting after its first run ended; got "
        f"{[(r['StepStatus'], r.get('StartTime'), r.get('EndTime')) for r in stop_after]!r}"
    )


def _assert_execution_arn(ctx, role_arn: str, pipeline: str, arn: str) -> None:
    """An execution ARN names this Region, account and pipeline, then the execution id."""
    partition = role_arn.split(":")[1]
    pattern = (
        rf"arn:{re.escape(partition)}:sagemaker:{re.escape(ctx.region)}:{ctx.account}:"
        rf"pipeline/{re.escape(pipeline.lower())}/execution/[a-z0-9]+"
    )
    assert re.fullmatch(pattern, arn), (
        f"StartPipelineExecution must return an execution ARN of this pipeline in this Region "
        f"and account; got one shaped {re.sub(r'[0-9]', '9', arn.split(':')[-1])!r}"
    )


def _stop_runs(sm, arn: str) -> list:
    """Every run of the Fail step that the execution's step list reports."""
    out: list = []
    for page in sm.get_paginator("list_pipeline_execution_steps").paginate(
            PipelineExecutionArn=arn):
        out.extend(s for s in page["PipelineExecutionSteps"] if s["StepName"] == _STOP_STEP)
    return out


def _token(ctx, label: str) -> str:
    # ClientRequestToken is 32 to 128 characters.
    return (ctx.unique_name(f"retry-{label}-") + "-" + "0" * 32)[:64]


def _refusal(call) -> tuple:
    """The (code, message) a refused call returned; an accepted call fails the check."""
    try:
        resp = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but was accepted: {resp!r}")


def _definition() -> str:
    return json.dumps({
        "Version": "2020-12-01",
        "Parameters": [{"Name": "Mode", "Type": "String", "DefaultValue": "go"}],
        "Steps": [{
            "Name": _GUARD_STEP,
            "Type": "Condition",
            "Arguments": {
                "Conditions": [{
                    "Type": "Equals",
                    "LeftValue": {"Get": "Parameters.Mode"},
                    "RightValue": "halt",
                }],
                "IfSteps": [{
                    "Name": _STOP_STEP,
                    "Type": "Fail",
                    "Arguments": {"ErrorMessage": "mode requested a stop"},
                }],
                "ElseSteps": [],
            },
        }],
    })


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-smretry-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sagemaker.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return role["Arn"]


def _make_pipeline(ctx, sm, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-smretry-pl-")[:80]
    deadline = time.monotonic() + _ROLE_READY_S
    delay = 1.0
    for _attempt in range(10):
        try:
            sm.create_pipeline(
                PipelineName=name,
                PipelineDefinition=_definition(),
                RoleArn=role_arn,
                ClientRequestToken=_token(ctx, "create"),
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            # A just-created role can take a moment before SageMaker may assume it.
            if exc.response["Error"]["Code"] != "ValidationException" or (
                    time.monotonic() >= deadline):
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    else:
        raise AssertionError(f"CreatePipeline did not accept the new role within {_ROLE_READY_S}s")
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_pipeline(PipelineName=name, ClientRequestToken=_token(ctx, "del")),
        "ResourceNotFound"))
    return name


def _start(sm, pipeline: str, mode: str) -> str:
    return sm.start_pipeline_execution(
        PipelineName=pipeline,
        PipelineParameters=[{"Name": "Mode", "Value": mode}],
        ClientRequestToken=(f"start-{mode}-" + "0" * 40)[:40] + str(time.time_ns())[-12:],
    )["PipelineExecutionArn"]


def _await_end(ctx, sm, arn: str, since=None) -> dict:
    """Poll to a terminal status; with ``since``, one last modified after that instant."""
    budget_s = min(_RUN_BUDGET_S, _wait_budget(ctx, 60))
    deadline = time.monotonic() + budget_s
    while True:
        desc = sm.describe_pipeline_execution(PipelineExecutionArn=arn)
        done = desc["PipelineExecutionStatus"] in _TERMINAL
        if done and since is not None:
            done = desc["LastModifiedTime"] > since
        if done:
            return desc
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"execution did not settle within {budget_s:.0f}s; last status "
                f"{desc['PipelineExecutionStatus']!r}, modified {desc['LastModifiedTime']!r}, "
                f"steps {_step_view(sm, arn)!r}")
        time.sleep(2)


def _step_view(sm, arn: str) -> list:
    """Every step run of the execution as sorted (name, status) pairs."""
    out: list = []
    for page in sm.get_paginator("list_pipeline_execution_steps").paginate(
            PipelineExecutionArn=arn):
        out.extend((s["StepName"], s["StepStatus"]) for s in page["PipelineExecutionSteps"])
    return sorted(out)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
