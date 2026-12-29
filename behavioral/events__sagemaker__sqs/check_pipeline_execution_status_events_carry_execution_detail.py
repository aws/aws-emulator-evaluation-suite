"""pipeline-execution-status-events-carry-execution-detail."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pipeline-execution-status-events-carry-execution-detail"
GROUP = "eventing"
SERVICES = ["events", "sagemaker", "sqs"]

_DETAIL_TYPE = "SageMaker Model Building Pipeline Execution Status Change"
_RUN_WAIT_S = 420.0
_DELIVERY_WAIT_S = 300.0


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


def _bounded(ctx, budget_s: float) -> float:
    left = ctx.time_left()
    return budget_s if left is None else min(budget_s, max(left - 45.0, 10.0))


def _definition() -> str:
    """A compute-free pipeline: one condition step on a parameter, with empty branches."""
    return json.dumps(
        {
            "Version": "2020-12-01",
            "Parameters": [{"Name": "Lane", "Type": "String", "DefaultValue": "left"}],
            "Steps": [
                {
                    "Name": "PickLane",
                    "Type": "Condition",
                    "Arguments": {
                        "Conditions": [
                            {"Type": "Equals", "LeftValue": {"Get": "Parameters.Lane"}, "RightValue": "left"}
                        ],
                        "IfSteps": [],
                        "ElseSteps": [],
                    },
                }
            ],
        }
    )


def _create_pipeline(sm, name: str, role_arn: str) -> str:
    """CreatePipeline, retried a bounded number of times while the new role propagates."""
    for attempt in range(8):
        try:
            return sm.create_pipeline(
                PipelineName=name,
                PipelineDefinition=_definition(),
                RoleArn=role_arn,
            )["PipelineArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "role" not in err.get("Message", "").lower() or attempt == 7:
                raise
            time.sleep(min(4 * 2**attempt, 30))
    raise AssertionError("CreatePipeline never accepted the role")


def _drain(sqs, url: str) -> list[dict]:
    """One long-poll receive; every message is deleted and returned as its parsed event."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10).get("Messages", [])
    for m in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [json.loads(m["Body"]) for m in got]


_CANARY_SOURCE = "custom.pipeline-rule-probe"


def _rule_live(ctx, events, sqs, url: str, pipeline_arn: str, status: str, kept: list[dict]) -> None:
    """Send a custom event the rule's pattern also admits until one reaches ``url``.

    Its arrival proves the rule, its target and the queue policy are in effect; SageMaker's own
    events received meanwhile are kept in ``kept``.
    """
    marker = ctx.unique_name("probe-")
    detail = {"pipelineArn": pipeline_arn, "currentPipelineExecutionStatus": status, "probe": marker}
    for attempt in range(10):
        put = events.put_events(
            Entries=[{"Source": _CANARY_SOURCE, "DetailType": _DETAIL_TYPE, "Detail": json.dumps(detail)}]
        )
        assert put["FailedEntryCount"] == 0, f"PutEvents refused the probe event: {put['Entries']!r}"
        for _ in range(2):
            for e in _drain(sqs, url):
                if e["source"] == _CANARY_SOURCE:
                    if e["detail"].get("probe") == marker:
                        return
                else:
                    kept.append(e)
    raise AssertionError(f"no probe event matching status {status!r} reached the rule's queue after 10 sends")


@tags("axis:happy-path", "cap:c4", "concern:eventing", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A pipeline execution's Succeeded status change reaches a default-bus rule matching its
    pipeline ARN as an event whose resources and detail name that pipeline and execution, whose
    previous status is Executing, and which carries the execution's display name and description.
    """
    sm = ctx.client("sagemaker")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")

    queue = ctx.unique_name("sim2real-xsvc-plev-")
    url = sqs.create_queue(QueueName=queue)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue"))
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(queue)}", url), f"unexpected queue URL {url!r}"
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(queue)}", queue_arn), (
        f"unexpected queue ARN {queue_arn!r}"
    )

    role = ctx.unique_name("sim2real-xsvc-plev-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"unexpected role ARN {role_arn!r}"
    )

    pipeline = ctx.unique_name("sim2real-xsvc-plev-pl-")
    pipeline_arn = _create_pipeline(sm, pipeline, role_arn)
    ctx.on_cleanup(_teardown(lambda: sm.delete_pipeline(PipelineName=pipeline), "ResourceNotFound"))
    pipeline_pat = rf"arn:[^:]+:sagemaker:{re.escape(ctx.region)}:{ctx.account}:pipeline/{re.escape(pipeline)}"
    assert re.fullmatch(pipeline_pat, pipeline_arn, re.IGNORECASE), f"unexpected pipeline ARN {pipeline_arn!r}"

    rule = ctx.unique_name("sim2real-xsvc-plev-rule-")
    pattern = {"source": ["aws.sagemaker", _CANARY_SOURCE], "detail-type": [_DETAIL_TYPE], "detail": {"pipelineArn": [pipeline_arn]}}
    rule_arn = events.put_rule(Name=rule, EventPattern=json.dumps(pattern), State="ENABLED")["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:[^:]+:events:{re.escape(ctx.region)}:{ctx.account}:rule/{re.escape(rule)}", rule_arn), (
        f"unexpected rule ARN {rule_arn!r}"
    )
    sqs.set_queue_attributes(
        QueueUrl=url,
        Attributes={
            "Policy": json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "events.amazonaws.com"},
                            "Action": "sqs:SendMessage",
                            "Resource": queue_arn,
                            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
                        }
                    ],
                }
            )
        },
    )
    put = events.put_targets(Rule=rule, Targets=[{"Id": "status-queue", "Arn": queue_arn}])
    ctx.on_cleanup(
        _teardown(lambda: events.remove_targets(Rule=rule, Ids=["status-queue"]), "ResourceNotFoundException")
    )
    assert put["FailedEntryCount"] == 0, f"PutTargets refused the queue target: {put['FailedEntries']!r}"

    seen: list[dict] = []
    _rule_live(ctx, events, sqs, url, pipeline_arn, "Executing", seen)

    display = ctx.unique_name("run-")[:80]
    description = f"status events for {display}"
    exec_arn = sm.start_pipeline_execution(
        PipelineName=pipeline,
        PipelineExecutionDisplayName=display,
        PipelineExecutionDescription=description,
    )["PipelineExecutionArn"]
    assert re.fullmatch(rf"{pipeline_pat}/execution/[a-z0-9]+", exec_arn, re.IGNORECASE), (
        f"unexpected pipeline execution ARN {exec_arn!r}"
    )

    budget = _bounded(ctx, _RUN_WAIT_S)
    deadline = time.monotonic() + budget
    status = sm.describe_pipeline_execution(PipelineExecutionArn=exec_arn)["PipelineExecutionStatus"]
    while status == "Executing":
        if time.monotonic() > deadline:
            raise AssertionError(f"the pipeline execution was still Executing after {budget:.0f}s")
        # poll-interval: a run takes minutes; a longer pause keeps the read count inside the call budget
        time.sleep(5)
        status = sm.describe_pipeline_execution(PipelineExecutionArn=exec_arn)["PipelineExecutionStatus"]
    assert status == "Succeeded", f"a condition-only pipeline execution ended {status!r}, expected 'Succeeded'"

    budget = _bounded(ctx, _DELIVERY_WAIT_S)
    deadline = time.monotonic() + budget
    while not any(e["detail"].get("currentPipelineExecutionStatus") == "Succeeded" for e in seen):
        if time.monotonic() > deadline:
            statuses = [e["detail"].get("currentPipelineExecutionStatus") for e in seen]
            raise AssertionError(f"no Succeeded status event reached the queue in {budget:.0f}s; saw {statuses!r}")
        seen.extend(e for e in _drain(sqs, url) if e["source"] != _CANARY_SOURCE)

    assert all(e["source"] == "aws.sagemaker" and e["detail-type"] == _DETAIL_TYPE for e in seen), (
        f"the queue received events of other sources or types: {[(e['source'], e['detail-type']) for e in seen]!r}"
    )
    done = next(e for e in seen if e["detail"]["currentPipelineExecutionStatus"] == "Succeeded")
    detail = done["detail"]
    assert detail["pipelineArn"] == pipeline_arn, "the Succeeded event names a different pipeline ARN"
    assert detail["pipelineExecutionArn"] == exec_arn, "the Succeeded event names a different execution ARN"
    assert set(done["resources"]) == {pipeline_arn, exec_arn}, (
        f"the Succeeded event lists {len(done['resources'])} resource(s), expected the pipeline and its execution"
    )
    assert detail["previousPipelineExecutionStatus"] == "Executing", (
        f"the Succeeded event's previous status was {detail['previousPipelineExecutionStatus']!r}, expected 'Executing'"
    )
    assert detail.get("pipelineExecutionDisplayName") == display, (
        f"the event carried display name {detail.get('pipelineExecutionDisplayName')!r}, expected {display!r}"
    )
    assert detail.get("pipelineExecutionDescription") == description, (
        f"the event carried description {detail.get('pipelineExecutionDescription')!r}, expected {description!r}"
    )
    assert done["region"] == ctx.region, f"the event's region was {done['region']!r}, expected {ctx.region!r}"
    assert done["account"] == ctx.account, (
        f"the event's account field is {len(str(done['account']))} characters and differs from the check's account"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
