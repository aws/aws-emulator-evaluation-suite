"""refarch-sfn-poller-loop-without-a-terminal-state-rejected."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-sfn-poller-loop-without-a-terminal-state-rejected"
GROUP = "job-poller-topology"
SERVICES = ["stepfunctions"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A job poller whose Choice only loops back to the Wait, with no Succeed, Fail or End state,
    is refused InvalidDefinition MISSING_END_STATE and creates nothing; the poller with its exits is accepted.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-amazon-states-language.html
    """
    sfn = ctx.client("stepfunctions")
    submit_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{ctx.unique_name('sim2real-submit-')}"
    check_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{ctx.unique_name('sim2real-check-')}"
    role_arn = _create_role(
        ctx, "states.amazonaws.com",
        [{"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": [submit_arn, check_arn]}],
    )

    # Positive control: the poller with its FAILED and SUCCEEDED exits is accepted.
    good = _poller_definition(submit_arn, check_arn, wait_seconds=30, timeout_seconds=300)
    sm_arn = _create_state_machine(ctx, good, role_arn)
    status = sfn.describe_state_machine(stateMachineArn=sm_arn)["status"]
    assert status == "ACTIVE", f"the poller with its exits should be ACTIVE, got {status!r}"

    # Break exactly one thing: the Choice keeps only a RUNNING branch, so every path loops.
    loop = _poller_definition(submit_arn, check_arn, wait_seconds=30, timeout_seconds=300)
    loop["States"]["JobComplete"]["Choices"] = [
        {"Variable": "$.status", "StringEquals": "RUNNING", "Next": "Wait30Seconds"}]
    for exit_state in ("JobFailed", "GetFinalJobStatus"):
        del loop["States"][exit_state]
    name = ctx.unique_name("sim2real-poller-loop-")
    got = _error(ctx, lambda: sfn.create_state_machine(
        name=name, definition=json.dumps(loop), roleArn=role_arn, type="STANDARD", tags=_SFN_TAGS))
    expected = ("InvalidDefinition",
                "Invalid State Machine Definition: 'MISSING_END_STATE: Workflow has no terminal "
                "state at null'")
    assert got == expected, f"a poller loop with no terminal state was answered {got!r}, expected {expected!r}"
    listed = [m["name"] for page in sfn.get_paginator("list_state_machines").paginate()
              for m in page.get("stateMachines") or [] if m["name"] == name]
    assert listed == [], f"the refused definition must create no state machine, found {listed!r}"


_SFN_TAGS = [{"key": "sim2real:managed", "value": "true"}]


def _error(ctx, create) -> tuple[str, str]:
    """The (code, message) create() raises; a wrongly created state machine is deleted, then RAISES."""
    try:
        arn = create()["stateMachineArn"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    ctx.on_cleanup(lambda: ctx.client("stepfunctions").delete_state_machine(stateMachineArn=arn))
    raise AssertionError(f"the loop-only definition was accepted as {arn}; real AWS rejects it")


_LAMBDA_RETRY = [{
    "ErrorEquals": ["Lambda.ClientExecutionTimeoutException", "Lambda.ServiceException",
                    "Lambda.AWSLambdaException", "Lambda.SdkClientException",
                    "Lambda.TooManyRequestsException"],
    "IntervalSeconds": 2, "MaxAttempts": 3, "BackoffRate": 2,
}]


def _poller_definition(submit_arn, check_arn, *, wait_seconds, timeout_seconds, retry=True):
    """A job-poller ASL: submit -> wait -> check -> choice, with the Default looping back.

    `retry` reproduces the Retry block aws-cdk-lib's tasks.LambdaInvoke emits by default
    (retryOnServiceExceptions).
    """
    def task(arn, nxt=None):
        st = {"Type": "Task", "Resource": "arn:aws:states:::lambda:invoke",
              "OutputPath": "$.Payload",
              "Parameters": {"FunctionName": arn, "Payload.$": "$"}}
        if retry:
            st["Retry"] = [dict(r) for r in _LAMBDA_RETRY]
        if nxt:
            st["Next"] = nxt
        else:
            st["End"] = True
        return st

    return {
        "StartAt": "SubmitJob",
        "TimeoutSeconds": timeout_seconds,
        "States": {
            "SubmitJob": task(submit_arn, "Wait30Seconds"),
            "Wait30Seconds": {"Type": "Wait", "Seconds": wait_seconds, "Next": "CheckStatus"},
            "CheckStatus": task(check_arn, "JobComplete"),
            "JobComplete": {"Type": "Choice", "Choices": [
                {"Variable": "$.status", "StringEquals": "FAILED", "Next": "JobFailed"},
                {"Variable": "$.status", "StringEquals": "SUCCEEDED", "Next": "GetFinalJobStatus"},
            ], "Default": "Wait30Seconds"},
            "JobFailed": {"Type": "Fail", "Error": "DescribeJob returned FAILED",
                          "Cause": "AWS Batch Job Failed"},
            "GetFinalJobStatus": task(check_arn),
        },
    }


def _create_role(ctx, principal, statements):
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-role-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real:managed", "Value": "true"}])
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))  # LIFO: after the policy
    policy_name = f"{role_name}-policy"
    iam.put_role_policy(
        RoleName=role_name, PolicyName=policy_name,
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name))
    return iam.get_role(RoleName=role_name)["Role"]["Arn"]


def _create_state_machine(ctx, definition, role_arn):
    sfn = ctx.client("stepfunctions")
    name = ctx.unique_name("sim2real-poller-")
    arn = sfn.create_state_machine(
        name=name, definition=json.dumps(definition), roleArn=role_arn, type="STANDARD",
        tags=_SFN_TAGS,
    )["stateMachineArn"]
    ctx.on_cleanup(lambda: sfn.delete_state_machine(stateMachineArn=arn))
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
