"""pipeline-success-event-not-routed-to-failure-status-rule."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pipeline-success-event-not-routed-to-failure-status-rule"
GROUP = "eventing-filter"
SERVICES = ["events", "sagemaker", "sqs"]

_DETAIL_TYPE = "SageMaker Model Building Pipeline Execution Status Change"
_RUN_WAIT_S = 420.0
_DELIVERY_WAIT_S = 300.0
_HOLD_FLOOR_S = 30.0
_HOLD_CAP_S = 600.0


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


def _allow_rules(sqs, url: str, queue_arn: str, rule_arns: list[str]) -> None:
    statement = {
        "Effect": "Allow",
        "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": rule_arns}},
    }
    policy = {"Version": "2012-10-17", "Statement": [statement]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})


def _queue_counts(sqs, url: str) -> tuple[int, int]:
    attrs = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    )["Attributes"]
    return int(attrs["ApproximateNumberOfMessages"]), int(attrs["ApproximateNumberOfMessagesNotVisible"])


def _status_pattern(pipeline_arn: str, statuses: list[str] | None) -> str:
    detail: dict = {"pipelineArn": [pipeline_arn]}
    if statuses is not None:
        detail["currentPipelineExecutionStatus"] = statuses
    return json.dumps({"source": ["aws.sagemaker", _CANARY_SOURCE], "detail-type": [_DETAIL_TYPE], "detail": detail})


def _run_to_end(ctx, sm, pipeline: str, pipeline_pat: str, label: str) -> tuple[str, float]:
    """Start one execution and wait until it leaves Executing; it must end Succeeded.

    Returns the execution ARN and the monotonic time its end was first observed.
    """
    arn = sm.start_pipeline_execution(PipelineName=pipeline, PipelineExecutionDisplayName=label)[
        "PipelineExecutionArn"
    ]
    assert re.fullmatch(rf"{pipeline_pat}/execution/[a-z0-9]+", arn, re.IGNORECASE), (
        f"unexpected pipeline execution ARN {arn!r}"
    )
    budget = _bounded(ctx, _RUN_WAIT_S)
    deadline = time.monotonic() + budget
    status = sm.describe_pipeline_execution(PipelineExecutionArn=arn)["PipelineExecutionStatus"]
    while status == "Executing":
        if time.monotonic() > deadline:
            raise AssertionError(f"execution {label!r} was still Executing after {budget:.0f}s")
        # poll-interval: a run takes minutes; a longer pause keeps the read count inside the call budget
        time.sleep(5)
        status = sm.describe_pipeline_execution(PipelineExecutionArn=arn)["PipelineExecutionStatus"]
    assert status == "Succeeded", f"execution {label!r} ended {status!r}, expected 'Succeeded'"
    return arn, time.monotonic()


def _wait_success_event(ctx, sqs, url: str, exec_arn: str, also: list[dict], which: str) -> list[dict]:
    """Drain ``url`` until the Succeeded event of ``exec_arn`` arrives; ``also`` collects every event."""
    budget = _bounded(ctx, _DELIVERY_WAIT_S)
    deadline = time.monotonic() + budget
    while not any(
        e["detail"].get("pipelineExecutionArn") == exec_arn
        and e["detail"].get("currentPipelineExecutionStatus") == "Succeeded"
        for e in also
    ):
        if time.monotonic() > deadline:
            statuses = sorted({e["detail"].get("currentPipelineExecutionStatus") for e in also})
            raise AssertionError(
                f"the {which} queue got no Succeeded event for its execution within {budget:.0f}s; "
                f"it saw {len(also)} event(s) with statuses {statuses!r}"
            )
        also.extend(e for e in _drain(sqs, url) if e["source"] != _CANARY_SOURCE)
    return also


@tags("axis:negative-delivery", "cap:c4", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A rule matching only the Failed and Stopped statuses of a pipeline receives nothing when an
    execution succeeds, while a sibling rule on the same pipeline receives its Succeeded event; once
    the rule also matches Succeeded, the next execution's Succeeded event reaches its queue.
    """
    sm = ctx.client("sagemaker")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")

    wide_q = ctx.unique_name("sim2real-xsvc-plfw-")
    wide_url = sqs.create_queue(QueueName=wide_q)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=wide_url), "AWS.SimpleQueueService.NonExistentQueue"))
    narrow_q = ctx.unique_name("sim2real-xsvc-plfn-")
    narrow_url = sqs.create_queue(QueueName=narrow_q)["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=narrow_url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    wide_arn = sqs.get_queue_attributes(QueueUrl=wide_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    narrow_arn = sqs.get_queue_attributes(QueueUrl=narrow_url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    for name, url, arn in ((wide_q, wide_url, wide_arn), (narrow_q, narrow_url, narrow_arn)):
        assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(name)}", url), f"unexpected queue URL {url!r}"
        assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn), (
            f"unexpected queue ARN {arn!r}"
        )

    role = ctx.unique_name("sim2real-xsvc-plf-role-")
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

    pipeline = ctx.unique_name("sim2real-xsvc-plf-pl-")
    pipeline_arn = _create_pipeline(sm, pipeline, role_arn)
    ctx.on_cleanup(_teardown(lambda: sm.delete_pipeline(PipelineName=pipeline), "ResourceNotFound"))
    pipeline_pat = rf"arn:[^:]+:sagemaker:{re.escape(ctx.region)}:{ctx.account}:pipeline/{re.escape(pipeline)}"
    assert re.fullmatch(pipeline_pat, pipeline_arn, re.IGNORECASE), f"unexpected pipeline ARN {pipeline_arn!r}"

    wide_rule = ctx.unique_name("sim2real-xsvc-plfw-rule-")
    wide_rule_arn = events.put_rule(Name=wide_rule, EventPattern=_status_pattern(pipeline_arn, None))["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=wide_rule), "ResourceNotFoundException"))
    narrow_rule = ctx.unique_name("sim2real-xsvc-plfn-rule-")
    narrow_rule_arn = events.put_rule(
        Name=narrow_rule, EventPattern=_status_pattern(pipeline_arn, ["Failed", "Stopped"])
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=narrow_rule), "ResourceNotFoundException"))
    for name, arn in ((wide_rule, wide_rule_arn), (narrow_rule, narrow_rule_arn)):
        assert re.fullmatch(rf"arn:[^:]+:events:{re.escape(ctx.region)}:{ctx.account}:rule/{re.escape(name)}", arn), (
            f"unexpected rule ARN {arn!r}"
        )
    _allow_rules(sqs, wide_url, wide_arn, [wide_rule_arn])
    _allow_rules(sqs, narrow_url, narrow_arn, [narrow_rule_arn])

    for rule, arn in ((wide_rule, wide_arn), (narrow_rule, narrow_arn)):
        put = events.put_targets(Rule=rule, Targets=[{"Id": "q", "Arn": arn}])
        ctx.on_cleanup(_teardown(lambda r=rule: events.remove_targets(Rule=r, Ids=["q"]), "ResourceNotFoundException"))
        assert put["FailedEntryCount"] == 0, f"PutTargets refused a queue target: {put['FailedEntries']!r}"

    wide_seen: list[dict] = []
    narrow_seen: list[dict] = []
    _rule_live(ctx, events, sqs, wide_url, pipeline_arn, "Executing", wide_seen)
    _rule_live(ctx, events, sqs, narrow_url, pipeline_arn, "Failed", narrow_seen)
    _drain(sqs, wide_url)

    first, ended = _run_to_end(ctx, sm, pipeline, pipeline_pat, ctx.unique_name("first-")[:80])
    wide_seen = _wait_success_event(ctx, sqs, wide_url, first, wide_seen, "sibling rule")
    latency = time.monotonic() - ended
    # absence window: three times the sibling rule's measured delivery latency on the same pipeline
    hold = min(max(3 * latency, _HOLD_FLOOR_S), _HOLD_CAP_S)
    hold_until = time.monotonic() + hold
    while time.monotonic() < hold_until:
        wide_seen.extend(e for e in _drain(sqs, wide_url) if e["source"] != _CANARY_SOURCE)
        narrow_seen.extend(e for e in _drain(sqs, narrow_url) if e["source"] != _CANARY_SOURCE)
    wide_statuses = sorted({e["detail"]["currentPipelineExecutionStatus"] for e in wide_seen})
    assert "Succeeded" in wide_statuses, f"the sibling rule's queue saw statuses {wide_statuses!r}"
    assert narrow_seen == [], (
        f"the Failed/Stopped rule's queue received {len(narrow_seen)} event(s) with statuses "
        f"{[e['detail'].get('currentPipelineExecutionStatus') for e in narrow_seen]!r} for a succeeded execution"
    )
    counts = _queue_counts(sqs, narrow_url)
    assert counts == (0, 0), (
        f"the Failed/Stopped rule's queue holds {counts[0]} visible and {counts[1]} in-flight message(s) "
        "after a succeeded execution, expected none"
    )

    events.put_rule(Name=narrow_rule, EventPattern=_status_pattern(pipeline_arn, ["Failed", "Stopped", "Succeeded"]))
    described = events.describe_rule(Name=narrow_rule)
    assert "Succeeded" in json.loads(described["EventPattern"])["detail"]["currentPipelineExecutionStatus"], (
        f"DescribeRule still shows pattern {described['EventPattern']!r}"
    )
    assert described["State"] == "ENABLED", f"the updated rule is {described['State']!r}, expected ENABLED"
    _rule_live(ctx, events, sqs, narrow_url, pipeline_arn, "Succeeded", narrow_seen)
    second, _ = _run_to_end(ctx, sm, pipeline, pipeline_pat, ctx.unique_name("second-")[:80])
    narrow_seen = _wait_success_event(ctx, sqs, narrow_url, second, narrow_seen, "widened rule")
    narrow_execs = {e["detail"]["pipelineExecutionArn"] for e in narrow_seen}
    narrow_statuses = {e["detail"]["currentPipelineExecutionStatus"] for e in narrow_seen}
    assert narrow_execs == {second}, (
        f"after the pattern change the queue saw events of {len(narrow_execs)} execution(s), expected only the second"
    )
    assert narrow_statuses == {"Succeeded"}, (
        f"the Failed/Stopped/Succeeded rule's queue saw statuses {sorted(narrow_statuses)!r}, expected only Succeeded"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
