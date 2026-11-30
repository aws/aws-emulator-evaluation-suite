"""minimum-privilege-caller-invalid-pipeline-parameter-name-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "minimum-privilege-caller-invalid-pipeline-parameter-name-rejected"
GROUP = "pipeline-trigger"
SERVICES = ["iam", "sagemaker", "scheduler", "sts"]

_PROPAGATION_DEADLINE_S = 180.0
_BAD_NAME = "Run.Label"
_GOOD_NAME = "Run-Label_2"
_TRUST_NOT_YET = (
    "The execution role you provide must allow AWS EventBridge Scheduler to assume the role."
)

# The caller policy the SageMaker developer guide gives for creating pipeline triggers.
_TRIGGER_AUTHOR_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "scheduler:ListSchedules",
                "scheduler:GetSchedule",
                "scheduler:CreateSchedule",
                "scheduler:UpdateSchedule",
                "scheduler:DeleteSchedule",
            ],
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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _settled_refusal(fn) -> tuple[str, str]:
    """The refusal ``fn`` meets once the caller's own grant reads as propagated: an
    AccessDeniedException from a lagging grant is retried within a bound."""
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        got = _refusal(fn)
        if got[0] != "AccessDeniedException" or time.monotonic() > deadline:
            return got
        time.sleep(2)


def _make_role(ctx, iam, principal: dict, inline: dict | None) -> str:
    role = ctx.unique_name("sim2real-xsvc-role-")
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    if inline is not None:
        iam.put_role_policy(RoleName=role, PolicyName="grant", PolicyDocument=json.dumps(inline))
        ctx.on_cleanup(
            _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="grant"), "NoSuchEntity")
        )
    return arn


def _session_client(ctx, sts, role_arn: str):
    """A Scheduler client signed as ``role_arn``; the new role's trust can lag, so AccessDenied
    on AssumeRole is retried within a bound."""
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName="param-author")["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
            time.sleep(2)
    return ctx.client(
        "scheduler",
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )


def _target(pipeline_arn: str, role_arn: str, param_name: str) -> dict:
    return {
        "Arn": pipeline_arn,
        "RoleArn": role_arn,
        "SageMakerPipelineParameters": {
            "PipelineParameterList": [{"Name": param_name, "Value": "nightly"}]
        },
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A pipeline trigger whose parameter name breaks the name pattern is refused with a
    validation error and not created; its legal neighbour from the same caller is stored.

    Reference: https://docs.aws.amazon.com/scheduler/latest/APIReference/API_SageMakerPipelineParameter.html
    """
    iam = ctx.client("iam")
    sm = ctx.client("sagemaker")
    sched = ctx.client("scheduler")
    sts = ctx.client("sts")

    pipe_role = _make_role(ctx, iam, {"Service": "sagemaker.amazonaws.com"}, None)
    pipeline = ctx.unique_name("sim2real-xsvc-pipe-")
    definition = {
        "Version": "2020-12-01",
        "Parameters": [{"Name": _GOOD_NAME, "Type": "String", "DefaultValue": "daily"}],
        "Steps": [
            {
                "Name": "Gate",
                "Type": "Condition",
                "Arguments": {
                    "Conditions": [
                        {
                            "Type": "Equals",
                            "LeftValue": {"Get": f"Parameters.{_GOOD_NAME}"},
                            "RightValue": "daily",
                        }
                    ],
                    "IfSteps": [],
                    "ElseSteps": [],
                },
            }
        ],
    }
    pipeline_arn = sm.create_pipeline(
        PipelineName=pipeline,
        PipelineDefinition=json.dumps(definition),
        RoleArn=pipe_role,
        ClientRequestToken=str(uuid.uuid4()),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["PipelineArn"]
    ctx.on_cleanup(
        _teardown(
            lambda: sm.delete_pipeline(PipelineName=pipeline, ClientRequestToken=str(uuid.uuid4())),
            "ResourceNotFound",
        )
    )

    invoke_role = _make_role(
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
    author_role = _make_role(
        ctx, iam, {"AWS": f"arn:aws:iam::{ctx.account}:root"}, _TRIGGER_AUTHOR_POLICY
    )
    author = _session_client(ctx, sts, author_role)

    # Disabled schedules: the claim is what CreateSchedule accepts, so nothing ever fires.
    good = ctx.unique_name("sim2real-xsvc-trigger-")
    ctx.on_cleanup(_teardown(lambda: sched.delete_schedule(Name=good), "ResourceNotFoundException"))
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            author.create_schedule(
                Name=good,
                ScheduleExpression="rate(1 day)",
                FlexibleTimeWindow={"Mode": "OFF"},
                State="DISABLED",
                Target=_target(pipeline_arn, invoke_role, _GOOD_NAME),
            )
            break
        except ClientError as exc:
            # A fresh session, role grant or execution-role trust can be refused until IAM
            # propagates.
            err = exc.response["Error"]
            settling = err["Code"] in ("UnrecognizedClientException", "AccessDeniedException") or (
                err["Code"], err.get("Message")
            ) == ("ValidationException", _TRUST_NOT_YET)
            if not settling or time.monotonic() > deadline:
                raise
            time.sleep(2)
    stored = author.get_schedule(Name=good)["Target"]["SageMakerPipelineParameters"]
    assert stored == {"PipelineParameterList": [{"Name": _GOOD_NAME, "Value": "nightly"}]}, (
        f"the legal parameter name was stored as {stored!r}"
    )

    bad = ctx.unique_name("sim2real-xsvc-trigger-")
    ctx.on_cleanup(_teardown(lambda: sched.delete_schedule(Name=bad), "ResourceNotFoundException"))
    got = _settled_refusal(
        lambda: author.create_schedule(
            Name=bad,
            ScheduleExpression="rate(1 day)",
            FlexibleTimeWindow={"Mode": "OFF"},
            State="DISABLED",
            Target=_target(pipeline_arn, invoke_role, _BAD_NAME),
        )
    )
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{_BAD_NAME}' at "
        "'target.sageMakerPipelineParameters.pipelineParameterList.1.member.name' failed to "
        "satisfy constraint: Member must satisfy regular expression pattern: [A-Za-z0-9\\-_]*",
    )
    assert got == expected, f"the illegal parameter name answered {got!r}"

    absent_code, absent_msg = _refusal(lambda: sched.get_schedule(Name=bad))
    assert absent_code == "ResourceNotFoundException", (
        f"the refused schedule must not exist; GetSchedule gave {absent_code!r}"
    )
    assert absent_msg.startswith("Schedule ") and absent_msg.endswith(" does not exist."), (
        f"GetSchedule on the refused name answered {absent_msg!r}"
    )
    assert bad in absent_msg, "GetSchedule's not-found message should name the refused schedule"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
