"""list-pipeline-executions-of-deleted-pipeline-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-pipeline-executions-of-deleted-pipeline-rejected"
GROUP = "pipelines-execution-status"
SERVICES = ["sagemaker"]


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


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
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-lpd-role-")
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


def _create(ctx, sm, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-lpd-pl-")
    definition = json.dumps({
        "Version": "2020-12-01",
        "Parameters": [],
        "Steps": [{"Name": "Stop", "Type": "Fail", "Arguments": {"ErrorMessage": "stop"}}],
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


def _await_absent(sm, name: str, budget_s: float) -> tuple[str, str]:
    """Poll DescribePipeline until the deleted pipeline is not found; return that refusal."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sm.describe_pipeline(PipelineName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFound":
                return "ResourceNotFound", exc.response["Error"].get("Message", "")
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"DescribePipeline still finds the pipeline {budget_s}s after delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListPipelineExecutions answers a live pipeline with an empty list, and refuses the same
    name once the pipeline is deleted with ResourceNotFound naming the pipeline's ARN.
    """
    sm = ctx.client("sagemaker")
    name = _create(ctx, sm, _role(ctx))
    arn = sm.describe_pipeline(PipelineName=name)["PipelineArn"]
    assert arn == f"arn:aws:sagemaker:{ctx.region}:{ctx.account}:pipeline/{name}", (
        f"the pipeline ARN has an unexpected form ({len(arn)} chars)"
    )

    live = sm.list_pipeline_executions(PipelineName=name)
    assert live["PipelineExecutionSummaries"] == [], (
        f"a pipeline never started must list no executions, got {live['PipelineExecutionSummaries']!r}"
    )

    sm.delete_pipeline(PipelineName=name)
    _await_absent(sm, name, 120)

    for label, ident in (("by name", name), ("by ARN", arn)):
        code, msg = _refusal(lambda: sm.list_pipeline_executions(PipelineName=ident))
        assert code == "ResourceNotFound", f"listing a deleted pipeline {label}: got code {code!r}"
        assert msg.startswith("Pipeline '") and msg.endswith(f"{name}' does not exist."), (
            f"listing a deleted pipeline {label}: the message must name the pipeline as not "
            f"existing, got {msg!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
