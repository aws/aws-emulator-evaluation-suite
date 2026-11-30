"""minimum-privilege-caller-trigger-starts-pipeline-with-parameter."""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "minimum-privilege-caller-trigger-starts-pipeline-with-parameter"
GROUP = "pipeline-trigger"
SERVICES = ["iam", "sagemaker", "scheduler", "sts"]

_PROPAGATION_DEADLINE_S = 180.0
_FIRE_DEADLINE_S = 420.0
_RUN_DEADLINE_S = 300.0
_PARAM = "RunLabel"
_TRUST_NOT_YET = (
    "The execution role you provide must allow AWS EventBridge Scheduler to assume the role."
)

# The caller policy the SageMaker developer guide gives for creating pipeline triggers.
_MINIMUM_CALLER_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Action": [
                "scheduler:ListSchedules",
                "scheduler:GetSchedule",
                "scheduler:CreateSchedule",
                "scheduler:UpdateSchedule",
                "scheduler:DeleteSchedule",
            ],
            "Effect": "Allow",
            "Resource": ["*"],
        },
        {
            "Effect": "Allow",
            "Action": "iam:PassRole",
            "Resource": "arn:aws:iam::*:role/*",
            "Condition": {"StringLike": {"iam:PassedToService": "scheduler.amazonaws.com"}},
        },
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _definition() -> str:
    """A pipeline whose one step is a condition on its parameter, so it runs without compute."""
    return json.dumps(
        {
            "Version": "2020-12-01",
            "Parameters": [{"Name": _PARAM, "Type": "String", "DefaultValue": "unset"}],
            "Steps": [
                {
                    "Name": "CheckLabel",
                    "Type": "Condition",
                    "Arguments": {
                        "Conditions": [
                            {
                                "Type": "Equals",
                                "LeftValue": {"Get": f"Parameters.{_PARAM}"},
                                "RightValue": "unset",
                            }
                        ],
                        "IfSteps": [],
                        "ElseSteps": [],
                    },
                }
            ],
        }
    )


def _role(ctx, iam, trust_principal: dict, policy: dict | None) -> str:
    name = ctx.unique_name("sim2real-xsvc-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": trust_principal, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if policy is not None:
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(
            _teardown(
                lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"
            )
        )
    return arn


def _assume(sts, role_arn: str) -> dict:
    """Credentials for ``role_arn``; a fresh role's trust can lag, so AccessDenied is retried."""
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName="trigger-author")["Credentials"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
            time.sleep(2)


def _wait_executions_terminal(sm, pipeline: str) -> None:
    """Every execution of ``pipeline`` reaches a terminal status before the pipeline is deleted."""
    deadline = time.monotonic() + 240
    while True:
        pages = sm.get_paginator("list_pipeline_executions").paginate(PipelineName=pipeline)
        live = [
            e["PipelineExecutionArn"]
            for page in pages
            for e in page["PipelineExecutionSummaries"]
            if e["PipelineExecutionStatus"] in ("Executing", "Stopping")
        ]
        if not live:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(live)} pipeline execution(s) still running at cleanup")
        time.sleep(2)


@tags(
    "axis:happy-path", "cap:c4", "concern:data-plane", "concern:eventing", "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A caller holding only the documented minimum trigger policy creates a one-time schedule
    that starts the SageMaker pipeline, and the execution runs with the parameter it passed.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/dg/pipeline-eventbridge.html
    """
    iam = ctx.client("iam")
    sm = ctx.client("sagemaker")
    sched = ctx.client("scheduler")
    sts = ctx.client("sts")
    label = ctx.unique_name("run-")

    pipeline_role = _role(ctx, iam, {"Service": "sagemaker.amazonaws.com"}, None)
    pipeline = ctx.unique_name("sim2real-xsvc-pipe-")
    pipeline_arn = sm.create_pipeline(
        PipelineName=pipeline,
        PipelineDefinition=_definition(),
        RoleArn=pipeline_role,
        ClientRequestToken=str(uuid.uuid4()),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["PipelineArn"]
    ctx.on_cleanup(
        _teardown(
            lambda: sm.delete_pipeline(PipelineName=pipeline, ClientRequestToken=str(uuid.uuid4())),
            "ResourceNotFound",
        )
    )
    ctx.on_cleanup(lambda: _wait_executions_terminal(sm, pipeline))

    target_role = _role(
        ctx,
        iam,
        {"Service": "scheduler.amazonaws.com"},
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "sagemaker:StartPipelineExecution", "Resource": pipeline_arn}
            ],
        },
    )
    caller_role = _role(ctx, iam, {"AWS": f"arn:aws:iam::{ctx.account}:root"}, _MINIMUM_CALLER_POLICY)
    creds = _assume(sts, caller_role)
    author = ctx.client(
        "scheduler",
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )

    name = ctx.unique_name("sim2real-xsvc-trigger-")
    ctx.on_cleanup(
        _teardown(lambda: sched.delete_schedule(Name=name), "ResourceNotFoundException")
    )
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        # Read the clock per attempt so a create that waits on IAM still names a future time.
        fire_at = datetime.now(timezone.utc) + timedelta(seconds=90)
        try:
            author.create_schedule(
                Name=name,
                ScheduleExpression=f"at({fire_at.strftime('%Y-%m-%dT%H:%M:%S')})",
                ScheduleExpressionTimezone="UTC",
                FlexibleTimeWindow={"Mode": "OFF"},
                Target={
                    "Arn": pipeline_arn,
                    "RoleArn": target_role,
                    "SageMakerPipelineParameters": {
                        "PipelineParameterList": [{"Name": _PARAM, "Value": label}]
                    },
                },
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A fresh session, role grant or execution-role trust can be refused until IAM
            # propagates.
            settling = err["Code"] in ("UnrecognizedClientException", "AccessDeniedException") or (
                err["Code"], err.get("Message")
            ) == ("ValidationException", _TRUST_NOT_YET)
            if not settling:
                raise
            if time.monotonic() > deadline:
                raise
            time.sleep(2)

    stored = author.get_schedule(Name=name)["Target"]
    assert stored["Arn"] == pipeline_arn, "the schedule's target is not the pipeline"
    assert stored["SageMakerPipelineParameters"] == {
        "PipelineParameterList": [{"Name": _PARAM, "Value": label}]
    }, f"the schedule stored pipeline parameters {stored.get('SageMakerPipelineParameters')!r}"

    deadline = time.monotonic() + min(_FIRE_DEADLINE_S, ctx.time_left() or _FIRE_DEADLINE_S)
    while True:
        runs = sm.list_pipeline_executions(PipelineName=pipeline)["PipelineExecutionSummaries"]
        if runs:
            break
        if time.monotonic() > deadline:
            raise AssertionError("the one-time schedule never started a pipeline execution")
        time.sleep(2)
    run_arn = runs[0]["PipelineExecutionArn"]

    deadline = time.monotonic() + min(_RUN_DEADLINE_S, ctx.time_left() or _RUN_DEADLINE_S)
    while True:
        status = sm.describe_pipeline_execution(PipelineExecutionArn=run_arn)[
            "PipelineExecutionStatus"
        ]
        if status not in ("Executing", "Stopping") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status == "Succeeded", f"the scheduled pipeline execution ended {status!r}"

    # Read again once the run is terminal: a one-time schedule starts the pipeline exactly once.
    every_run = [
        e["PipelineExecutionArn"]
        for page in sm.get_paginator("list_pipeline_executions").paginate(PipelineName=pipeline)
        for e in page["PipelineExecutionSummaries"]
    ]
    assert every_run == [run_arn], (
        f"after its run ended, the one-time schedule had started {len(every_run)} executions"
    )

    params = {
        p["Name"]: p["Value"]
        for p in sm.list_pipeline_parameters_for_execution(PipelineExecutionArn=run_arn)[
            "PipelineParameters"
        ]
    }
    assert params == {_PARAM: label}, f"the execution ran with parameters {params!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
