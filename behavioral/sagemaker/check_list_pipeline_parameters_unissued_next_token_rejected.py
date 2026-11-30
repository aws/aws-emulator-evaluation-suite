"""list-pipeline-parameters-unissued-next-token-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-pipeline-parameters-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["sagemaker"]

_FORGED = "c2ltMnJlYWwtcGFyYW1zLW5ldmVyLWlzc3VlZA=="
_ROLE_READY_S = 120.0
_TERMINAL_S = 240.0
_TERMINAL = ("Succeeded", "Failed", "Stopped")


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _role(ctx) -> str:
    """A role SageMaker may assume, with no permissions: the pipeline runs no job."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-plp-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sagemaker.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _definition(params: dict[str, str]) -> str:
    """One Condition step with empty branches over string parameters; it runs no compute."""
    return json.dumps({
        "Version": "2020-12-01",
        "Parameters": [{"Name": k, "Type": "String", "DefaultValue": "unset"} for k in params],
        "Steps": [{
            "Name": "Gate",
            "Type": "Condition",
            "Arguments": {
                "Conditions": [{
                    "Type": "Equals",
                    "LeftValue": {"Get": f"Parameters.{next(iter(params))}"},
                    "RightValue": "never-equal",
                }],
                "IfSteps": [],
                "ElseSteps": [],
            },
        }],
    })


def _delete_pipeline(sm, name: str, execution_arn: str) -> None:
    """Wait for the execution to end, then delete the pipeline and wait until it is gone."""
    deadline = time.monotonic() + _TERMINAL_S
    while True:
        status = sm.describe_pipeline_execution(PipelineExecutionArn=execution_arn)[
            "PipelineExecutionStatus"
        ]
        if status in _TERMINAL:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {status!r} after {_TERMINAL_S}s")
        time.sleep(2)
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
            raise AssertionError(f"pipeline {name} still described 60s after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListPipelineParametersForExecution pages an execution's parameters through the NextToken it
    issues, each once, and refuses a NextToken it never issued.
    """
    sm = ctx.client("sagemaker")
    role_arn = _role(ctx)
    params = {f"P{i}": ctx.unique_name(f"v{i}-") for i in range(3)}
    name = ctx.unique_name("sim2real-plp-")

    attempt = 0
    while True:
        attempt += 1
        try:
            sm.create_pipeline(
                PipelineName=name,
                PipelineDefinition=_definition(params),
                RoleArn=role_arn,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            # A new role can take a few seconds before SageMaker may assume it.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt >= 8:
                raise
            time.sleep(min(2 ** attempt, 20))
    ctx.on_cleanup(_teardown(lambda: sm.delete_pipeline(PipelineName=name), "ResourceNotFound"))

    execution_arn = sm.start_pipeline_execution(
        PipelineName=name,
        PipelineParameters=[{"Name": k, "Value": v} for k, v in params.items()],
    )["PipelineExecutionArn"]
    ctx.on_cleanup(lambda: _delete_pipeline(sm, name, execution_arn))

    def page(token: str | None) -> dict:
        kwargs = {"PipelineExecutionArn": execution_arn, "MaxResults": 1}
        if token is not None:
            kwargs["NextToken"] = token
        return sm.list_pipeline_parameters_for_execution(**kwargs)

    # Positive control: the issued tokens walk every parameter exactly once.
    walked: list[tuple[str, str]] = []
    token = None
    for _ in range(len(params) + 2):
        resp = page(token)
        walked.extend((p["Name"], p["Value"]) for p in resp["PipelineParameters"])
        token = resp.get("NextToken")
        if not token:
            break
    assert not token, f"NextToken still present after {len(params) + 2} pages: {walked!r}"
    assert len(walked) == len(set(walked)), f"a parameter repeated across pages: {walked!r}"
    assert dict(walked) == params, (
        f"the pages listed {sorted(walked)!r}, expected exactly {sorted(params.items())!r}"
    )

    first = page(None)
    assert first.get("NextToken"), f"three parameters at MaxResults=1 must page; got {first!r}"

    refused = _refusal(lambda: page(_FORGED))
    assert refused == ("ValidationException", "Invalid or expired next token"), (
        f"a NextToken the operation never issued must be refused; got {refused!r}"
    )

    # The refusal does not disturb the execution's parameters, read whole on one page.
    whole = sm.list_pipeline_parameters_for_execution(
        PipelineExecutionArn=execution_arn, MaxResults=100
    )
    got = {p["Name"]: p["Value"] for p in whole["PipelineParameters"]}
    assert got == params, f"after the refusal the execution lists {got!r}, expected {params!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
