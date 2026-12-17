"""pipeline-integer-parameter-non-integer-value-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pipeline-integer-parameter-non-integer-value-rejected"
GROUP = "validation"
SERVICES = ["sagemaker"]

_PARAM = "ShardCount"
_FINISHED = ("Succeeded", "Failed", "Stopped")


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


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _assumable_role(ctx) -> str:
    """An IAM role trusting SageMaker and granting nothing: no step of the pipeline runs a job."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-pint-")
    doc = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sagemaker.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(doc),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    return arn


def _definition(default: object) -> str:
    """An Integer parameter beside one Condition step over literals, so no step reads it."""
    return json.dumps({
        "Version": "2020-12-01",
        "Parameters": [{"Name": _PARAM, "Type": "Integer", "DefaultValue": default}],
        "Steps": [{
            "Name": "LiteralGate",
            "Type": "Condition",
            "Arguments": {
                "Conditions": [{"Type": "Equals", "LeftValue": 4, "RightValue": 5}],
                "IfSteps": [],
                "ElseSteps": [],
            },
        }],
    })


def _wait_finished(sm, arn: str, budget_s: float) -> str:
    """Poll an execution until it reaches a terminal status and return that status."""
    deadline = time.monotonic() + budget_s
    while True:
        status = sm.describe_pipeline_execution(PipelineExecutionArn=arn)["PipelineExecutionStatus"]
        if status in _FINISHED:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_pipeline(sm, name: str) -> None:
    """Delete the pipeline once its executions have ended, then wait until it no longer reads."""
    pages = sm.get_paginator("list_pipeline_executions").paginate(PipelineName=name)
    for page in pages:
        for summary in page["PipelineExecutionSummaries"]:
            _wait_finished(sm, summary["PipelineExecutionArn"], 240.0)
    sm.delete_pipeline(PipelineName=name)
    deadline = time.monotonic() + 60
    while True:
        try:
            sm.describe_pipeline(PipelineName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"pipeline {name} still readable 60s after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A pipeline's Integer parameter accepts only integers: a non-integer default refuses the
    create and creates nothing, and a non-integer override refuses the start and starts nothing,
    while the integer neighbours create, start and list the value given.
    """
    sm = ctx.client("sagemaker")
    role_arn = _assumable_role(ctx)
    good = ctx.unique_name("sim2real-pint-ok-")
    bad = ctx.unique_name("sim2real-pint-no-")

    # Positive control first: a new role can take a few seconds before SageMaker may assume it.
    attempt = 0
    while True:
        attempt += 1
        try:
            sm.create_pipeline(
                PipelineName=good,
                PipelineDefinition=_definition(3),
                RoleArn=role_arn,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt >= 8:
                raise
            time.sleep(min(2 ** attempt, 20))
    ctx.on_cleanup(_teardown(lambda: _remove_pipeline(sm, good), "ResourceNotFound"))
    declared = json.loads(sm.describe_pipeline(PipelineName=good)["PipelineDefinition"])
    assert declared["Parameters"] == [
        {"Name": _PARAM, "Type": "Integer", "DefaultValue": 3}
    ], f"the created pipeline declares {declared['Parameters']!r}"

    def create_bad():
        resp = sm.create_pipeline(
            PipelineName=bad,
            PipelineDefinition=_definition("three"),
            RoleArn=role_arn,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_teardown(lambda: _remove_pipeline(sm, bad), "ResourceNotFound"))
        return resp

    got = _refused(create_bad)
    assert got == (
        "ValidationException",
        f"Parameter Default Value for Parameter Name [{_PARAM}] is invalid.",
    ), (
        f"a non-integer default for an Integer parameter gave {got!r}"
    )
    code, message = _refused(lambda: sm.describe_pipeline(PipelineName=bad))
    assert code == "ResourceNotFound" and "does not exist" in message, (
        f"the refused pipeline must not exist; DescribePipeline gave {code!r}: {message!r}"
    )

    def start(value: str) -> str:
        return sm.start_pipeline_execution(
            PipelineName=good, PipelineParameters=[{"Name": _PARAM, "Value": value}]
        )["PipelineExecutionArn"]

    code, message = _refused(lambda: start("seven"))
    assert code == "ValidationException" and all(
        part in message for part in (f"'{_PARAM}'", "'Integer'", "'seven'")
    ), (
        f"a non-integer override for an Integer parameter gave {code!r}: {message!r}"
    )
    started = [
        s
        for page in sm.get_paginator("list_pipeline_executions").paginate(PipelineName=good)
        for s in page["PipelineExecutionSummaries"]
    ]
    assert started == [], f"the refused start left {len(started)} execution(s) behind"

    arn = start("7")
    deadline = time.monotonic() + 60
    while True:
        arns = [
            s["PipelineExecutionArn"]
            for page in sm.get_paginator("list_pipeline_executions").paginate(PipelineName=good)
            for s in page["PipelineExecutionSummaries"]
        ]
        if arn in arns:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the started execution never listed; saw {len(arns)} others")
        time.sleep(2)
    assert arns == [arn], f"the pipeline lists {len(arns)} executions, expected only the one started"
    listed = sm.list_pipeline_parameters_for_execution(PipelineExecutionArn=arn)
    values = {p["Name"]: p["Value"] for p in listed["PipelineParameters"]}
    assert values == {_PARAM: "7"}, f"the integer override listed as {values!r}"
    status = _wait_finished(sm, arn, min(240.0, (ctx.time_left() or 900.0) - 60))
    assert status == "Succeeded", f"the execution with an integer override ended {status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
