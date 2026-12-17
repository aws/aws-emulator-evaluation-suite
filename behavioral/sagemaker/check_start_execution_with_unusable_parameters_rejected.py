"""start-execution-with-unusable-parameters-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-with-unusable-parameters-rejected"
GROUP = "pipelines"
SERVICES = ["sagemaker"]

_FINISHED = ("Succeeded", "Failed", "Stopped")


def _wait_s(ctx, cap_s: float, keep_s: float) -> float:
    """``cap_s`` seconds, shortened so ``keep_s`` of the check's remaining time stays unused."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - keep_s))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` meets; an accepted call raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but was accepted: {answer!r}")


def _status(sm, arn: str) -> str:
    return sm.describe_pipeline_execution(PipelineExecutionArn=arn)["PipelineExecutionStatus"]


def _settled(ctx, sm, arn: str) -> str:
    """The execution's status once it has finished, polled within the check's budget."""
    deadline = time.monotonic() + _wait_s(ctx, 240, 45.0)
    while True:
        status = _status(sm, arn)
        if status in _FINISHED:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {status!r} after 240s")
        time.sleep(2)


def _executions(sm, pipeline: str) -> list[str]:
    pages = sm.get_paginator("list_pipeline_executions").paginate(PipelineName=pipeline)
    return [s["PipelineExecutionArn"] for p in pages for s in p["PipelineExecutionSummaries"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartPipelineExecution refuses a parameter the pipeline does not declare and a non-integer
    value for an Integer parameter, starting nothing; a declared, well-typed value runs.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/dg/build-and-manage-parameters.html
    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_StartPipelineExecution.html
    """
    sm = ctx.client("sagemaker")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-params-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    pipeline = ctx.unique_name("sim2real-params-")
    definition = json.dumps({
        "Version": "2020-12-01",
        "Parameters": [{"Name": "Rounds", "Type": "Integer", "DefaultValue": 2}],
        "Steps": [{
            "Name": "EnoughRounds", "Type": "Condition",
            "Arguments": {
                "Conditions": [{"Type": "GreaterThanOrEqualTo",
                                "LeftValue": {"Get": "Parameters.Rounds"}, "RightValue": 1}],
                "IfSteps": [], "ElseSteps": []}}],
    })
    for attempt in range(8):
        try:
            sm.create_pipeline(PipelineName=pipeline, PipelineDefinition=definition,
                               RoleArn=role_arn, Tags=[{"Key": "sim2real", "Value": CHECK}])
            break
        except ClientError as exc:
            # A role IAM has just created can be refused until it propagates.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: sm.delete_pipeline(
        PipelineName=pipeline, ClientRequestToken=uuid.uuid4().hex), "ResourceNotFound"))

    def start(parameters):
        return sm.start_pipeline_execution(
            PipelineName=pipeline, PipelineParameters=parameters,
            ClientRequestToken=uuid.uuid4().hex)

    undeclared = _refused(lambda: start([{"Name": "Epochs", "Value": "3"}]))
    mistyped = _refused(lambda: start([{"Name": "Rounds", "Value": "three"}]))
    preamble = "Encountered errors when validating the provided pipeline parameters. "
    code, message = undeclared
    assert code == "ValidationException", f"an undeclared parameter: got {undeclared!r}"
    assert message.startswith(preamble) and message.endswith(
        "The following provided parameters are not present in the pipeline definition: "
        "[Parameter(name=Epochs, value=3)]. "), f"an undeclared parameter: got {message!r}"
    code, message = mistyped
    assert code == "ValidationException", f"a non-integer Integer value: got {mistyped!r}"
    assert message.startswith(preamble) and message.endswith(
        "Parameter 'Rounds' has type 'Integer' but was provided with an incompatible value of "
        "'three'. "), f"a non-integer Integer value: got {message!r}"
    assert _executions(sm, pipeline) == [], "a refused start must leave the pipeline with no execution"

    control = start([{"Name": "Rounds", "Value": "5"}])["PipelineExecutionArn"]
    assert _settled(ctx, sm, control) == "Succeeded", "the well-typed start did not succeed"
    used = sm.list_pipeline_parameters_for_execution(PipelineExecutionArn=control)
    values = {p["Name"]: p["Value"] for p in used["PipelineParameters"]}
    assert values == {"Rounds": "5"}, f"the execution ran with parameters {values!r}"
    assert _executions(sm, pipeline) == [control], (
        f"the pipeline lists {_executions(sm, pipeline)!r}, not only the accepted execution")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
