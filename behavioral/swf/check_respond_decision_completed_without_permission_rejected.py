"""respond-decision-completed-without-permission-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "respond-decision-completed-without-permission-rejected"
GROUP = "access-control"
SERVICES = ["swf"]

_POLLING = Config(read_timeout=75, retries={"max_attempts": 2})


def _undo_unless(undo, *missing: str):
    """Teardown around ``undo``: swallow the ``missing`` codes alone and re-raise the rest."""

    def wrapped() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return wrapped


def _refusal(fn) -> tuple:
    """(code, message) of the refusal ``fn`` meets; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _session_for(sts, role_arn: str, session: str) -> dict:
    """Credentials for ``role_arn``; a fresh role's trust can take a moment to be honoured."""
    delay = 1.0
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            return {
                "aws_access_key_id": creds["AccessKeyId"],
                "aws_secret_access_key": creds["SecretAccessKey"],
                "aws_session_token": creds["SessionToken"],
            }
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("assume_role retries exhausted")


def _pending_decision(swf, domain: str, task_list: str, budget_s: float = 150) -> dict:
    deadline = time.monotonic() + budget_s
    for _ in range(6):
        task = swf.poll_for_decision_task(
            domain=domain, taskList={"name": task_list}, identity="permitted-decider"
        )
        if task.get("taskToken"):
            return task
        if time.monotonic() > deadline:
            break
    raise AssertionError(f"no decision task was handed out on {task_list!r}")


def _event_types(swf, domain: str, execution: dict) -> list:
    pages = swf.get_paginator("get_workflow_execution_history").paginate(
        domain=domain, execution=execution
    )
    return [e["eventType"] for p in pages for e in p["events"]]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A principal with no SWF permission is refused RespondDecisionTaskCompleted with
    AccessDeniedException naming the domain; the decision task stays open, and a permitted
    caller then completes the workflow with the very same task token.
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    swf = ctx.client("swf", config=_POLLING)

    role_name = ctx.unique_name("sim2real-swf-nodecide-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    # The role carries no permission policy at all, so every SWF action is implicitly denied.
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo_unless(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    domain = ctx.unique_name("sim2real-swf-perm-")
    task_list = ctx.unique_name("sim2real-tl-")
    wf_type = {"name": "sim2real-guarded", "version": "1.0"}
    swf.register_domain(
        name=domain,
        workflowExecutionRetentionPeriodInDays="1",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    # A domain cannot be deleted; deprecating it retires it.
    ctx.on_cleanup(_undo_unless(lambda: swf.deprecate_domain(name=domain), "DomainDeprecatedFault"))
    swf.register_workflow_type(
        domain=domain,
        name=wf_type["name"],
        version=wf_type["version"],
        defaultTaskList={"name": task_list},
        defaultTaskStartToCloseTimeout="120",
        defaultExecutionStartToCloseTimeout="600",
        defaultChildPolicy="TERMINATE",
    )
    ctx.on_cleanup(
        _undo_unless(
            lambda: swf.deprecate_workflow_type(domain=domain, workflowType=wf_type),
            "TypeDeprecatedFault",
        )
    )

    workflow_id = ctx.unique_name("sim2real-guarded-")
    run_id = swf.start_workflow_execution(
        domain=domain, workflowId=workflow_id, workflowType=wf_type
    )["runId"]
    ctx.on_cleanup(
        _undo_unless(
            lambda: swf.terminate_workflow_execution(domain=domain, workflowId=workflow_id),
            "UnknownResourceFault",
        )
    )
    execution = {"workflowId": workflow_id, "runId": run_id}
    token = _pending_decision(swf, domain, task_list)["taskToken"]

    session = "sim2real-denied"
    denied_creds = _session_for(sts, role_arn, session)
    denied = ctx.client("swf", creds=denied_creds)
    # A just-issued session can be unknown to SWF for a moment; only that answer is retried.
    for attempt in range(10):
        code, message = _refusal(
            lambda: denied.respond_decision_task_completed(
                taskToken=token,
                decisions=[{
                    "decisionType": "CompleteWorkflowExecution",
                    "completeWorkflowExecutionDecisionAttributes": {"result": "from-denied"},
                }],
            )
        )
        if code != "UnrecognizedClientException":
            break
        time.sleep(min(0.5 * 2**attempt, 2.0))
    # The message names the refused caller and the domain's own ARN, as AWS reports both.
    caller = ctx.client("sts", creds=denied_creds).get_caller_identity()["Arn"]
    domain_arn = swf.describe_domain(name=domain)["domainInfo"]["arn"]
    assert domain_arn.endswith(f":/domain/{domain}"), "the domain ARN does not end in its name"
    expected = (
        f"User: {caller} is not authorized to perform: swf:RespondDecisionTaskCompleted on "
        f"resource: {domain_arn} because no identity-based policy allows the "
        f"swf:RespondDecisionTaskCompleted action"
    )
    assert (code, message) == ("AccessDeniedException", expected), (
        f"denied RespondDecisionTaskCompleted answered {code!r}; message matches the caller and "
        f"domain ARN: {message == expected}"
    )

    # Effect absent: the task was not completed and the run did not close.
    types = _event_types(swf, domain, execution)
    assert "DecisionTaskCompleted" not in types, f"denied call completed the task: {types!r}"
    info = swf.describe_workflow_execution(domain=domain, execution=execution)
    assert info["executionInfo"]["executionStatus"] == "OPEN", f"run after denial: {info!r}"
    assert types[-1] == "DecisionTaskStarted", f"the started task is no longer last: {types!r}"

    # Control: the permitted caller completes the workflow with the same token.
    swf.respond_decision_task_completed(
        taskToken=token,
        decisions=[{
            "decisionType": "CompleteWorkflowExecution",
            "completeWorkflowExecutionDecisionAttributes": {"result": "from-permitted"},
        }],
    )
    deadline = time.monotonic() + 60
    while True:
        info = swf.describe_workflow_execution(domain=domain, execution=execution)
        if info["executionInfo"]["executionStatus"] == "CLOSED" or time.monotonic() > deadline:
            break
        time.sleep(1)
    assert info["executionInfo"].get("closeStatus") == "COMPLETED", f"run: {info!r}"
    pages = swf.get_paginator("get_workflow_execution_history").paginate(
        domain=domain, execution=execution
    )
    closing = [
        e for p in pages for e in p["events"] if e["eventType"] == "WorkflowExecutionCompleted"
    ]
    assert len(closing) == 1, f"{len(closing)} WorkflowExecutionCompleted events"
    result = closing[0]["workflowExecutionCompletedEventAttributes"].get("result")
    assert result == "from-permitted", f"the run closed with result {result!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
