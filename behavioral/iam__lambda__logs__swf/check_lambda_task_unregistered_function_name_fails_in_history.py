"""lambda-task-unregistered-function-name-fails-in-history."""
from __future__ import annotations

import json
import time
import zipfile
from io import BytesIO

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-task-unregistered-function-name-fails-in-history"
GROUP = "swf-lambda-decision"
SERVICES = ["iam", "lambda", "logs", "swf"]

_HANDLER_SOURCE = """
def handler(event, context):
    return {"sum": sum(event.get("numbers", []))}
"""

#: The decision's outcome ultimately lands as exactly one of these on the execution history.
_TERMINAL_LAMBDA_TASK_EVENTS = frozenset({
    "LambdaFunctionCompleted", "LambdaFunctionFailed", "LambdaFunctionTimedOut",
    "StartLambdaFunctionFailed", "ScheduleLambdaFunctionFailed",
})

#: Lambda's own message while an execution role this fresh has not finished propagating; stable
#: and parameter-free, so it is safe to retry on exactly.
_ROLE_NOT_YET_ASSUMABLE = (
    "InvalidParameterValueException",
    "The role defined for the function cannot be assumed by Lambda.",
)

#: Lambda's message while a just-assumed role's signing keys have not finished propagating to
#: the Lambda control plane; stable apart from the request id, so the prefix/suffix pins it
#: exactly the same way the absent-function assertion below does.
_SECURITY_TOKEN_PROPAGATING_PREFIX = (
    "The security token included in the request is invalid. (Service: AWSLambda; "
    "Status Code: 403; Error Code: UnrecognizedClientException; Request ID: "
)
_SECURITY_TOKEN_PROPAGATING_SUFFIX = "; Proxy: null)"


@tags(
    "axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "concern:data-plane",
    "dp:api", "plane:control", "plane:data",
)
def run(ctx) -> None:
    """A ScheduleLambdaFunction decision naming a function that was never created records
    LambdaFunctionScheduled, LambdaFunctionStarted and a linked LambdaFunctionFailed naming the
    absent function, leaving the execution OPEN; the same decision naming a real one completes."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    swf = ctx.client("swf")

    exec_role_arn = _mint_role(
        ctx, iam, "lambda.amazonaws.com",
        managed_policy_arn="arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
    )
    fn_name, _fn_arn = _create_active_function(ctx, lam, logs, exec_role_arn)

    invoke_role_arn = _mint_role(
        ctx, iam, "swf.amazonaws.com",
        inline_policy={
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": "*"}],
        },
    )

    # SWF has no DeleteDomain, so the types and executions live in the account's shared domain.
    domain = _ensure_domain(swf)

    # ---- positive control first: proves the freshly minted lambdaRole already assumes and
    # invokes correctly, so a later failure in the negative case can only be the absent function
    # name, never IAM propagation that has not caught up yet ----
    control_wf_type = {"name": ctx.unique_name("sim2real-lamtask-ctrl-wftype-"), "version": "1.0"}
    control_task_list = ctx.unique_name("sim2real-lamtask-ctrl-tl-")
    swf.register_workflow_type(
        domain=domain, name=control_wf_type["name"], version=control_wf_type["version"],
        defaultTaskList={"name": control_task_list},
        defaultTaskStartToCloseTimeout="60", defaultExecutionStartToCloseTimeout="600",
        defaultChildPolicy="TERMINATE",
    )
    ctx.on_cleanup(lambda: _retire_workflow_type(swf, domain, control_wf_type))

    control_execution = _start_execution(
        ctx, swf, domain, control_wf_type, control_task_list, invoke_role_arn
    )
    control_terminal = _settle_lambda_task(
        swf, domain, control_execution, control_task_list, fn_name,
        payload={"numbers": [4, 5, 6]}, decision_tag="sim2real-lamtask-ctl",
    )
    assert control_terminal["eventType"] == "LambdaFunctionCompleted", (
        f"positive control: expected the real function to complete, got "
        f"{control_terminal['eventType']!r}: {control_terminal!r}"
    )
    completed_attrs = control_terminal["lambdaFunctionCompletedEventAttributes"]
    assert json.loads(completed_attrs["result"]) == {"sum": 15}, (
        f"positive control: expected Lambda result {{'sum': 15}}, got {completed_attrs['result']!r}"
    )

    # ---- the negative: the same role, now proven to work, schedules a function that was
    # never registered with Lambda at all ----
    missing_fn_name = ctx.unique_name("sim2real-lamtask-missing-")
    negative_wf_type = {"name": ctx.unique_name("sim2real-lamtask-neg-wftype-"), "version": "1.0"}
    negative_task_list = ctx.unique_name("sim2real-lamtask-neg-tl-")
    swf.register_workflow_type(
        domain=domain, name=negative_wf_type["name"], version=negative_wf_type["version"],
        defaultTaskList={"name": negative_task_list},
        defaultTaskStartToCloseTimeout="60", defaultExecutionStartToCloseTimeout="600",
        defaultChildPolicy="TERMINATE",
    )
    ctx.on_cleanup(lambda: _retire_workflow_type(swf, domain, negative_wf_type))

    negative_execution = _start_execution(
        ctx, swf, domain, negative_wf_type, negative_task_list, invoke_role_arn
    )
    negative_terminal = _settle_lambda_task(
        swf, domain, negative_execution, negative_task_list, missing_fn_name,
        payload={"numbers": [1, 2, 3]}, decision_tag="sim2real-lamtask-neg",
    )
    assert negative_terminal["eventType"] == "LambdaFunctionFailed", (
        f"expected the task naming an unregistered function to fail, got "
        f"{negative_terminal['eventType']!r}: {negative_terminal!r}"
    )
    failed_attrs = negative_terminal["lambdaFunctionFailedEventAttributes"]
    assert failed_attrs["reason"] == "ResourceNotFoundException", (
        f"expected failure reason 'ResourceNotFoundException', got {failed_attrs['reason']!r}"
    )

    # details is pinned exactly except the opaque request id Lambda mints per call
    expected_prefix = (
        f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:"
        f"{missing_fn_name}:$LATEST (Service: AWSLambda; Status Code: 404; "
        "Error Code: ResourceNotFoundException; Request ID: "
    )
    expected_suffix = "; Proxy: null)"
    details = failed_attrs["details"]
    assert details.startswith(expected_prefix) and details.endswith(expected_suffix), (
        f"expected details to read {expected_prefix!r} + <request id> + {expected_suffix!r}, "
        f"got {details!r}"
    )
    request_id = details[len(expected_prefix):-len(expected_suffix)]
    assert request_id and all(c in "0123456789abcdef-" for c in request_id), (
        f"expected a request id between the pinned prefix and suffix, got {request_id!r} "
        f"from {details!r}"
    )

    # the failure links back to the exact scheduling and start events it names
    events = swf.get_workflow_execution_history(domain=domain, execution=negative_execution)[
        "events"
    ]
    scheduled = next(e for e in events if e["eventType"] == "LambdaFunctionScheduled")
    started = next(e for e in events if e["eventType"] == "LambdaFunctionStarted")
    assert failed_attrs["scheduledEventId"] == scheduled["eventId"], (
        f"LambdaFunctionFailed.scheduledEventId {failed_attrs['scheduledEventId']} does not "
        f"name the LambdaFunctionScheduled event {scheduled['eventId']}"
    )
    assert failed_attrs["startedEventId"] == started["eventId"], (
        f"LambdaFunctionFailed.startedEventId {failed_attrs['startedEventId']} does not "
        f"name the LambdaFunctionStarted event {started['eventId']}"
    )
    assert scheduled["lambdaFunctionScheduledEventAttributes"]["name"] == missing_fn_name, (
        scheduled["lambdaFunctionScheduledEventAttributes"]
    )

    # the documented failure does not close the workflow execution
    described = swf.describe_workflow_execution(domain=domain, execution=negative_execution)
    assert described["executionInfo"]["executionStatus"] == "OPEN", (
        f"expected the execution to stay OPEN after the Lambda task failure, got "
        f"{described['executionInfo']['executionStatus']!r}"
    )


def _settle_lambda_task(swf, domain, execution, task_list, fn_name, *, payload, decision_tag):
    """Schedule ``fn_name`` as a Lambda task and return its terminal history event.

    Retries only the exact, bounded IAM-propagation window (StartLambdaFunctionFailed /
    ASSUME_ROLE_FAILED) on this brand-new lambdaRole; every other outcome is returned as-is for
    the caller to grade.
    """
    deadline = time.monotonic() + 90.0
    attempt = 0
    while True:
        attempt += 1
        task = _await_decision_task(swf, domain, task_list)
        before_ids = {
            e["eventId"]
            for e in swf.get_workflow_execution_history(domain=domain, execution=execution)[
                "events"
            ]
        }
        swf.respond_decision_task_completed(
            taskToken=task["taskToken"],
            decisions=[{
                "decisionType": "ScheduleLambdaFunction",
                "scheduleLambdaFunctionDecisionAttributes": {
                    "id": f"{decision_tag}-{attempt}",
                    "name": fn_name,
                    "control": decision_tag,
                    "input": json.dumps(payload),
                    "startToCloseTimeout": "30",
                },
            }],
        )
        terminal = _poll_for_new_terminal_event(swf, domain, execution, before_ids)
        if time.monotonic() < deadline and _is_propagation_transient(terminal):
            continue
        return terminal


def _is_propagation_transient(event):
    """Exactly the two IAM/STS propagation windows a brand-new lambdaRole can still be in."""
    cause = event.get("startLambdaFunctionFailedEventAttributes", {}).get("cause")
    if event["eventType"] == "StartLambdaFunctionFailed" and cause == "ASSUME_ROLE_FAILED":
        return True
    failed_attrs = event.get("lambdaFunctionFailedEventAttributes", {})
    details = failed_attrs.get("details", "")
    return (
        event["eventType"] == "LambdaFunctionFailed"
        and failed_attrs.get("reason") == "AWSLambdaException"
        and details.startswith(_SECURITY_TOKEN_PROPAGATING_PREFIX)
        and details.endswith(_SECURITY_TOKEN_PROPAGATING_SUFFIX)
    )


def _await_decision_task(swf, domain, task_list, attempts=15):
    for _ in range(attempts):
        task = swf.poll_for_decision_task(
            domain=domain, taskList={"name": task_list}, identity="sim2real-lamtask-decider",
        )
        if task.get("taskToken"):
            return task
    raise AssertionError(f"no decision task became available on task list {task_list!r}")


def _poll_for_new_terminal_event(swf, domain, execution, before_ids, *, timeout_s=30.0, interval_s=2.0):
    deadline = time.monotonic() + timeout_s
    while True:
        events = swf.get_workflow_execution_history(domain=domain, execution=execution)["events"]
        new_terminal = [
            e for e in events
            if e["eventId"] not in before_ids and e["eventType"] in _TERMINAL_LAMBDA_TASK_EVENTS
        ]
        if new_terminal:
            return new_terminal[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"no Lambda task terminal event appeared within {timeout_s}s")
        time.sleep(interval_s)


def _start_execution(ctx, swf, domain, wf_type, task_list, lambda_role_arn):
    workflow_id = ctx.unique_name("sim2real-lamtask-wf-")
    run_id = swf.start_workflow_execution(
        domain=domain, workflowId=workflow_id, workflowType=wf_type,
        taskList={"name": task_list}, lambdaRole=lambda_role_arn,
    )["runId"]
    execution = {"workflowId": workflow_id, "runId": run_id}
    ctx.on_cleanup(
        lambda: swf.terminate_workflow_execution(
            domain=domain, workflowId=workflow_id, runId=run_id
        )
    )
    return execution


def _mint_role(ctx, iam, trust_service, *, managed_policy_arn=None, inline_policy=None):
    role_name = ctx.unique_name(f"sim2real-lamtask-{trust_service.split('.')[0]}-role-")
    trust_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": trust_service}, "Action": "sts:AssumeRole"}
        ],
    }
    role = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust_policy), Path="/sim2real/",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_role(iam, role_name))
    if managed_policy_arn:
        iam.attach_role_policy(RoleName=role_name, PolicyArn=managed_policy_arn)
    if inline_policy:
        iam.put_role_policy(
            RoleName=role_name, PolicyName="sim2real-inline", PolicyDocument=json.dumps(inline_policy)
        )
    return role["Role"]["Arn"]


def _delete_role(iam, role_name):
    try:
        for policy_name in iam.list_role_policies(RoleName=role_name).get("PolicyNames", []):
            iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name)
        for policy in iam.list_attached_role_policies(RoleName=role_name).get("AttachedPolicies", []):
            iam.detach_role_policy(RoleName=role_name, PolicyArn=policy["PolicyArn"])
        iam.delete_role(RoleName=role_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _create_active_function(ctx, lam, logs, role_arn):
    name = ctx.unique_name("sim2real-lamtask-fn-")
    # registered before create_function, so LIFO reaps the log group AFTER delete_function
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("handler.py", _HANDLER_SOURCE)
    deadline = time.monotonic() + 90.0
    while True:
        try:
            created = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn,
                Handler="handler.handler", Code={"ZipFile": buf.getvalue()}, Timeout=10,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response.get("Error", {})
            if (err.get("Code"), err.get("Message")) == _ROLE_NOT_YET_ASSUMABLE and (
                time.monotonic() < deadline
            ):
                time.sleep(3)
                continue
            raise
    ctx.on_cleanup(lambda: lam.delete_function(FunctionName=name))
    _await_active(lam, name)
    return name, created["FunctionArn"]


def _await_active(lam, name, timeout_s=90.0, interval_s=2.0):
    deadline = time.monotonic() + timeout_s
    while True:
        state = lam.get_function_configuration(FunctionName=name)["State"]
        if state == "Active":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"function {name!r} did not become Active; last state {state!r}")
        time.sleep(interval_s)


def _reap_log_group(logs, name, *, reads=3, interval_s=5.0, budget_s=180.0):
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent.

    A buffered stream can flush after ``delete_function`` and recreate the group, so this
    re-deletes over a bounded window rather than once.
    """
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group {name!r} still present after {budget_s}s of deletes"
                )
            time.sleep(interval_s)


_DOMAIN_NAME = "sim2real-swf-shared"


def _ensure_domain(swf):
    """The account's shared SWF domain, registered if absent and never deprecated: SWF has no
    DeleteDomain, and a deprecated domain counts toward the registered-domain quota."""
    try:
        status = swf.describe_domain(name=_DOMAIN_NAME)["domainInfo"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise
        status = None
    try:
        if status is None:
            swf.register_domain(
                name=_DOMAIN_NAME,
                workflowExecutionRetentionPeriodInDays="1",
                tags=[{"key": "sim2real:infra", "value": "swf-shared"}],
            )
        elif status == "DEPRECATED":
            swf.undeprecate_domain(name=_DOMAIN_NAME)
    except ClientError as exc:
        # A concurrent run registered or restored it first.
        if exc.response["Error"]["Code"] != "DomainAlreadyExistsFault":
            raise
    return _DOMAIN_NAME


def _retire_workflow_type(swf, domain, wf_type):
    try:
        swf.deprecate_workflow_type(domain=domain, workflowType=wf_type)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "TypeDeprecatedFault":
            raise
    swf.delete_workflow_type(domain=domain, workflowType=wf_type)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
