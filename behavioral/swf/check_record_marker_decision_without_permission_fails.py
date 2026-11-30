"""record-marker-decision-without-permission-fails."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "record-marker-decision-without-permission-fails"
GROUP = "authorization"
SERVICES = ["swf", "iam", "sts"]

_DOMAIN = "sim2real-swf-shared"
_NOT_YET = ("AccessDenied", "AccessDeniedException", "InvalidClientTokenId",
            "UnrecognizedClientException")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ensure_domain(swf) -> str:
    """Register the working domain if it is missing; SWF domains cannot be deleted."""
    try:
        status = swf.describe_domain(name=_DOMAIN)["domainInfo"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise
        status = None
    try:
        if status is None:
            swf.register_domain(
                name=_DOMAIN,
                workflowExecutionRetentionPeriodInDays="1",
                tags=[{"key": "sim2real", "value": "swf"}],
            )
        elif status == "DEPRECATED":
            swf.undeprecate_domain(name=_DOMAIN)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DomainAlreadyExistsFault":
            raise
    return _DOMAIN


def _drop_workflow_type(swf, domain: str, ref: dict) -> None:
    try:
        swf.deprecate_workflow_type(domain=domain, workflowType=ref)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("TypeDeprecatedFault", "UnknownResourceFault"):
            raise
    _teardown(lambda: swf.delete_workflow_type(domain=domain, workflowType=ref),
              "UnknownResourceFault")()


def _once_permitted(fn, attempts: int = 10):
    """Call ``fn``, waiting out the propagation of the role's new IAM grant."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in _NOT_YET or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _history(swf, domain: str, execution: dict) -> list[dict]:
    pages = swf.get_paginator("get_workflow_execution_history").paginate(
        domain=domain, execution=execution)
    return [e for p in pages for e in p["events"]]


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A RecordMarker decision from a decider lacking swf:RecordMarker is recorded as RecordMarkerFailed
    with cause OPERATION_NOT_PERMITTED and no marker; a permitted decider then records the marker.

    Reference: https://docs.aws.amazon.com/amazonswf/latest/developerguide/swf-dev-iam.policies.html
    """
    swf = ctx.client("swf")
    iam = ctx.client("iam")
    domain = _ensure_domain(swf)
    task_list = ctx.unique_name("sim2real-swf-marker-tl-")

    wf_type = {"name": ctx.unique_name("sim2real-swf-marker-wf-"), "version": "v1"}
    swf.register_workflow_type(domain=domain, **wf_type)
    ctx.on_cleanup(lambda r=dict(wf_type): _drop_workflow_type(swf, domain, r))

    role = ctx.unique_name("sim2real-swf-marker-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "swf"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    # The decider may poll and complete decision tasks, but no decision pseudo-action is granted.
    decider_policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["swf:PollForDecisionTask", "swf:RespondDecisionTaskCompleted"],
        "Resource": f"arn:aws:swf:{ctx.region}:{ctx.account}:/domain/{domain}"}]}
    iam.put_role_policy(RoleName=role, PolicyName="decider",
                        PolicyDocument=json.dumps(decider_policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="decider"),
                             "NoSuchEntity"))
    creds = _once_permitted(lambda: ctx.client("sts").assume_role(
        RoleArn=role_arn, RoleSessionName=ctx.unique_name("decider-"))["Credentials"])
    restricted = ctx.client("swf", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    workflow_id = ctx.unique_name("sim2real-swf-marker-run-")
    run_id = swf.start_workflow_execution(
        domain=domain, workflowId=workflow_id, workflowType=wf_type, taskList={"name": task_list},
        executionStartToCloseTimeout="900", taskStartToCloseTimeout="60", childPolicy="TERMINATE",
    )["runId"]
    ctx.on_cleanup(_teardown(
        lambda: swf.terminate_workflow_execution(domain=domain, workflowId=workflow_id, runId=run_id),
        "UnknownResourceFault"))
    execution = {"workflowId": workflow_id, "runId": run_id}

    task = _once_permitted(
        lambda: restricted.poll_for_decision_task(domain=domain, taskList={"name": task_list}))
    assert task.get("taskToken"), f"the restricted decider got no decision task: {task!r}"
    _once_permitted(lambda: restricted.respond_decision_task_completed(
        taskToken=task["taskToken"], decisions=[{
            "decisionType": "RecordMarker",
            "recordMarkerDecisionAttributes": {"markerName": "checkpoint", "details": "denied"},
        }]))

    events = _history(swf, domain, execution)
    failed = [e for e in events if e["eventType"] == "RecordMarkerFailed"]
    assert len(failed) == 1, (
        f"expected one RecordMarkerFailed event, history types are {[e['eventType'] for e in events]!r}"
    )
    attrs = failed[0]["recordMarkerFailedEventAttributes"]
    completed = [e["eventId"] for e in events if e["eventType"] == "DecisionTaskCompleted"]
    got = (attrs["markerName"], attrs["cause"], attrs["decisionTaskCompletedEventId"])
    assert got == ("checkpoint", "OPERATION_NOT_PERMITTED", completed[-1]), (
        f"RecordMarkerFailed carries {got!r}, expected ('checkpoint', 'OPERATION_NOT_PERMITTED', "
        f"{completed[-1]!r})"
    )
    recorded = [e for e in events if e["eventType"] == "MarkerRecorded"]
    assert recorded == [], f"a marker was recorded despite the refusal: {recorded!r}"

    # Positive control: a decider holding every decision permission records the same marker.
    swf.signal_workflow_execution(domain=domain, workflowId=workflow_id, runId=run_id,
                                  signalName="retry")
    retry = swf.poll_for_decision_task(domain=domain, taskList={"name": task_list})
    assert retry.get("taskToken"), f"no decision task followed the failed decision: {retry!r}"
    swf.respond_decision_task_completed(taskToken=retry["taskToken"], decisions=[{
        "decisionType": "RecordMarker",
        "recordMarkerDecisionAttributes": {"markerName": "checkpoint", "details": "permitted"},
    }])

    events = _history(swf, domain, execution)
    recorded = [e["markerRecordedEventAttributes"] for e in events
                if e["eventType"] == "MarkerRecorded"]
    marks = [(m["markerName"], m.get("details")) for m in recorded]
    assert marks == [("checkpoint", "permitted")], (
        f"MarkerRecorded events are {marks!r}, expected [('checkpoint', 'permitted')]"
    )
    still_failed = [e for e in events if e["eventType"] == "RecordMarkerFailed"]
    assert len(still_failed) == 1, f"RecordMarkerFailed count changed to {len(still_failed)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
