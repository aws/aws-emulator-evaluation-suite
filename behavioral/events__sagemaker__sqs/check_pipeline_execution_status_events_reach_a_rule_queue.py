"""pipeline-execution-status-events-reach-a-rule-queue."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pipeline-execution-status-events-reach-a-rule-queue"
GROUP = "eventing"
SERVICES = ["events", "sagemaker", "sqs"]

_EXECUTION_EVENT = "SageMaker Model Building Pipeline Execution Status Change"
_STEP_EVENT = "SageMaker Model Building Pipeline Execution Step Status Change"
_STEP = "LevelGate"
_FINISHED = ("Succeeded", "Failed", "Stopped")
_STATUSES = {"Executing", "Stopping", "Stopped", "Failed", "Succeeded", "CompletedWithFailures"}
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "sagemaker.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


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


def _cap(ctx, want_s: float, reserve_s: float) -> float:
    left = ctx.time_left()
    if left is None:
        return want_s
    return max(5.0, min(want_s, left - reserve_s))


def _definition() -> str:
    """One Condition step on a pipeline parameter: no compute runs and the execution succeeds."""
    return json.dumps({
        "Version": "2020-12-01",
        "Parameters": [{"Name": "Level", "Type": "Integer", "DefaultValue": 2}],
        "Steps": [{
            "Name": _STEP,
            "Type": "Condition",
            "Arguments": {
                "Conditions": [{
                    "Type": "GreaterThanOrEqualTo",
                    "LeftValue": {"Get": "Parameters.Level"},
                    "RightValue": 1,
                }],
                "IfSteps": [],
                "ElseSteps": [],
            },
        }],
    })


def _finish(ctx, sm, execution_arn: str) -> str:
    """Poll the execution until it reaches a terminal status and return that status."""
    deadline = time.monotonic() + _cap(ctx, 180.0, 60.0)
    while True:
        status = sm.describe_pipeline_execution(
            PipelineExecutionArn=execution_arn)["PipelineExecutionStatus"]
        if status in _FINISHED:
            return status
        if time.monotonic() >= deadline:
            raise AssertionError(f"execution still {status!r} when the wait ran out")
        time.sleep(2.0)


def _drain_and_delete(ctx, sm, name: str) -> None:
    """Wait for every execution of the pipeline to end, then delete the pipeline."""
    for page in sm.get_paginator("list_pipeline_executions").paginate(PipelineName=name):
        for summary in page["PipelineExecutionSummaries"]:
            if summary["PipelineExecutionStatus"] not in _FINISHED:
                _finish(ctx, sm, summary["PipelineExecutionArn"])
    sm.delete_pipeline(PipelineName=name)


def _create_pipeline(sm, name: str, role_arn: str) -> str:
    """CreatePipeline, retried while a just-created role is not yet usable by SageMaker."""
    for attempt in range(8):
        try:
            return sm.create_pipeline(
                PipelineName=name, PipelineDefinition=_definition(), RoleArn=role_arn,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["PipelineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 16))
    raise AssertionError("unreachable")


def _run_to_success(ctx, sm, pipeline_arn: str, name: str, display: str) -> str:
    """Start one execution of the pipeline, require it to succeed and return its ARN."""
    execution_arn = sm.start_pipeline_execution(
        PipelineName=name, PipelineExecutionDisplayName=display,
    )["PipelineExecutionArn"]
    assert re.fullmatch(re.escape(pipeline_arn) + r"/execution/[a-z0-9]+", execution_arn), (
        f"StartPipelineExecution answered {execution_arn!r}"
    )
    status = _finish(ctx, sm, execution_arn)
    assert status == "Succeeded", f"the execution ended {status!r}"
    return execution_arn


def _drain_queue(sqs, url: str) -> list:
    """Every event body now on the queue, each message deleted once read."""
    got = []
    out = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    for msg in out.get("Messages", []):
        got.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return got


@tags("axis:happy-path", "cap:c4", "concern:eventing", "plane:data", "dp:api")
def run(ctx) -> None:
    """A pipeline execution that succeeds sends its execution and step status-change events to an
    EventBridge rule matching the pipeline, and the rule's SQS target receives both events; an
    execution of another pipeline sends nothing there.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/dg/automating-sagemaker-with-eventbridge.html
    """
    iam = ctx.client("iam")
    sm = ctx.client("sagemaker")
    sqs = ctx.client("sqs")
    events = ctx.client("events")

    role = ctx.unique_name("sim2real-xsvc-plev-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    queue = ctx.unique_name("sim2real-xsvc-plev-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    pipeline = ctx.unique_name("sim2real-xsvc-plev-").lower()
    pipeline_arn = _create_pipeline(sm, pipeline, role_arn)
    ctx.on_cleanup(_teardown(lambda: _drain_and_delete(ctx, sm, pipeline), "ResourceNotFound"))
    partition = pipeline_arn.split(":")[1]
    assert pipeline_arn == (
        f"arn:{partition}:sagemaker:{ctx.region}:{ctx.account}:pipeline/{pipeline}"
    ), f"CreatePipeline answered {pipeline_arn!r}"

    rule = ctx.unique_name("sim2real-xsvc-plev-")
    rule_arn = events.put_rule(
        Name=rule,
        EventPattern=json.dumps({
            "source": ["aws.sagemaker"],
            "detail-type": [_EXECUTION_EVENT, _STEP_EVENT],
            "detail": {"pipelineArn": [pipeline_arn]},
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    put = events.put_targets(Rule=rule, Targets=[{"Id": "queue", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(
        lambda: events.remove_targets(Rule=rule, Ids=["queue"]), "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"PutTargets reported {put['FailedEntries']!r}"

    started: dict = {}
    seen: list = []
    matched = None
    # A rule created moments ago may miss the first execution's events; run another, bounded.
    for attempt in range(3):
        display = f"run-{attempt}"
        started[_run_to_success(ctx, sm, pipeline_arn, pipeline, display)] = display
        deadline = time.monotonic() + _cap(ctx, 60.0, 90.0)
        while matched is None and time.monotonic() < deadline:
            seen.extend(_drain_queue(sqs, url))
            for arn in started:
                done = [e for e in seen if e.get("detail-type") == _EXECUTION_EVENT
                        and e["detail"].get("pipelineExecutionArn") == arn
                        and e["detail"].get("currentPipelineExecutionStatus") == "Succeeded"]
                step = [e for e in seen if e.get("detail-type") == _STEP_EVENT
                        and e["detail"].get("pipelineExecutionArn") == arn
                        and e["detail"].get("currentStepStatus") == "Succeeded"]
                if done and step:
                    matched = (arn, done[0], step[0])
                    break
        if matched is not None:
            break
    assert matched is not None, (
        f"no Succeeded execution and step event pair arrived for {len(started)} execution(s); "
        f"received {[(e.get('detail-type'), e.get('detail')) for e in seen]!r}"
    )

    arn, done, step = matched
    assert done["source"] == "aws.sagemaker", f"execution event source was {done['source']!r}"
    assert (done["account"], done["region"]) == (ctx.account, ctx.region), (
        f"execution event came from {done['account']!r}/{done['region']!r}"
    )
    assert set(done["resources"]) == {pipeline_arn, arn}, (
        f"execution event resources were {done['resources']!r}"
    )
    assert done["detail"]["pipelineArn"] == pipeline_arn, f"detail was {done['detail']!r}"
    assert done["detail"]["pipelineExecutionDisplayName"] == started[arn], (
        f"display name was {done['detail'].get('pipelineExecutionDisplayName')!r}, "
        f"expected {started[arn]!r}"
    )
    previous = done["detail"].get("previousPipelineExecutionStatus")
    assert previous in _STATUSES - {"Succeeded"}, f"previous status was {previous!r}"
    assert (step["detail"]["stepName"], step["detail"]["stepType"]) == (_STEP, "Condition"), (
        f"step event detail was {step['detail']!r}"
    )
    assert set(step["resources"]) == {pipeline_arn, arn}, (
        f"step event resources were {step['resources']!r}"
    )

    other = ctx.unique_name("sim2real-xsvc-plev-").lower()
    other_arn = _create_pipeline(sm, other, role_arn)
    ctx.on_cleanup(_teardown(lambda: _drain_and_delete(ctx, sm, other), "ResourceNotFound"))
    assert other_arn == (
        f"arn:{partition}:sagemaker:{ctx.region}:{ctx.account}:pipeline/{other}"
    ), f"CreatePipeline answered {other_arn!r}"
    _run_to_success(ctx, sm, other_arn, other, "other-run")
    # The matched pipeline's next execution starts after the other one ended: its delivery bounds
    # the window in which the other pipeline's events would have arrived.
    barrier = _run_to_success(ctx, sm, pipeline_arn, pipeline, "barrier-run")
    deadline = time.monotonic() + _cap(ctx, 90.0, 60.0)
    while True:
        seen.extend(_drain_queue(sqs, url))
        if any(e.get("detail-type") == _EXECUTION_EVENT
               and e["detail"].get("pipelineExecutionArn") == barrier
               and e["detail"].get("currentPipelineExecutionStatus") == "Succeeded"
               for e in seen):
            break
        assert time.monotonic() < deadline, (
            f"no Succeeded event arrived for the later execution; received "
            f"{[(e.get('detail-type'), e.get('detail')) for e in seen]!r}"
        )
    foreign = [e for e in seen if e["detail"].get("pipelineArn") != pipeline_arn]
    assert foreign == [], f"the rule delivered events of another pipeline: {foreign!r}"

    listed = sm.list_pipeline_execution_steps(PipelineExecutionArn=arn)["PipelineExecutionSteps"]
    assert [(s["StepName"], s["StepStatus"]) for s in listed] == [(_STEP, "Succeeded")], (
        f"the execution's steps were {[(s['StepName'], s['StepStatus']) for s in listed]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
