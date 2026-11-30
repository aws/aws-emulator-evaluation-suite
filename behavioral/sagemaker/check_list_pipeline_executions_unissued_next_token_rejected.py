"""list-pipeline-executions-unissued-next-token-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-pipeline-executions-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["sagemaker"]

#: A well-formed token string the service never issued.
_FORGED = "c2ltMnJlYWwtZm9yZ2VkLXRva2Vu"
_ENDED = ("Succeeded", "Failed", "Stopped")


def _budget(ctx, cap_s: float, reserve_s: float = 0.0) -> float:
    """Seconds a wait may take: ``cap_s``, cut to the check's remaining time less ``reserve_s``
    but never under 5 s; ``cap_s`` when the check runs without a budget."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(5.0, min(cap_s, left - reserve_s))


def _definition() -> str:
    return json.dumps({
        "Version": "2020-12-01",
        "Parameters": [{"Name": "Flag", "Type": "String", "DefaultValue": "off"}],
        "Steps": [{
            "Name": "Probe",
            "Type": "Condition",
            "Arguments": {
                "Conditions": [{"Type": "Equals", "LeftValue": {"Get": "Parameters.Flag"},
                                "RightValue": "on"}],
                "IfSteps": [],
                "ElseSteps": [],
            },
        }],
    })


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _skip_absent(fn, code: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != code:
            raise


def _finish(sm, arn: str, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        st = sm.describe_pipeline_execution(PipelineExecutionArn=arn)["PipelineExecutionStatus"]
        if st in _ENDED:
            return st
        if time.monotonic() > deadline:
            raise AssertionError(f"execution never ended in {budget_s:.0f}s; last {st!r}")
        time.sleep(2)


def _delete_pipeline(sm, name: str, budget_s: float) -> None:
    for page in sm.get_paginator("list_pipeline_executions").paginate(PipelineName=name):
        for s in page["PipelineExecutionSummaries"]:
            _finish(sm, s["PipelineExecutionArn"], budget_s)
    _skip_absent(lambda: sm.delete_pipeline(PipelineName=name), "ResourceNotFound")
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            sm.describe_pipeline(PipelineName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFound":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"pipeline {name!r} still exists after delete")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListPipelineExecutions refuses a NextToken it never issued with ValidationException, while
    the token it did issue for the same request still returns the next execution."""
    sm = ctx.client("sagemaker")
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-pltok-")
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(policy),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda n=role: _skip_absent(lambda: iam.delete_role(RoleName=n), "NoSuchEntity"))

    pipeline = ctx.unique_name("sim2real-pltok-")
    for attempt in range(10):
        try:
            sm.create_pipeline(PipelineName=pipeline, PipelineDefinition=_definition(),
                               RoleArn=role_arn, Tags=[{"Key": "sim2real", "Value": CHECK}])
            break
        except ClientError as exc:
            # Bounded wait for the new role to become assumable.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda n=pipeline: _delete_pipeline(sm, n, _budget(ctx, 120.0)))

    started = []
    for _ in range(2):
        arn = sm.start_pipeline_execution(PipelineName=pipeline)["PipelineExecutionArn"]
        started.append(arn)
        assert _finish(sm, arn, _budget(ctx, 240.0)) == "Succeeded", (
            "a branchless Condition step execution did not succeed"
        )

    first = sm.list_pipeline_executions(PipelineName=pipeline, MaxResults=1)
    assert len(first["PipelineExecutionSummaries"]) == 1, (
        f"MaxResults=1 returned {len(first['PipelineExecutionSummaries'])} executions"
    )
    issued = first.get("NextToken")
    assert issued, "two executions listed one per page, yet the first page carried no NextToken"

    code, message = _refusal(lambda: sm.list_pipeline_executions(
        PipelineName=pipeline, MaxResults=1, NextToken=_FORGED))
    assert (code, message) == ("ValidationException", "Invalid or expired next token"), (
        f"a NextToken the service never issued gave {(code, message)!r}"
    )

    second = sm.list_pipeline_executions(PipelineName=pipeline, MaxResults=1, NextToken=issued)
    listed = [s["PipelineExecutionArn"] for s in
              first["PipelineExecutionSummaries"] + second["PipelineExecutionSummaries"]]
    assert sorted(listed) == sorted(started), (
        f"the issued token's two pages listed {len(set(listed) & set(started))} of the 2 executions"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
