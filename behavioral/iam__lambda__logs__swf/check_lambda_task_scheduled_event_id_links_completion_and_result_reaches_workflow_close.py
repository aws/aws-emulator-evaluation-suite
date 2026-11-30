"""lambda-task-scheduled-event-id-links-completion-and-result-reaches-workflow-close."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-task-scheduled-event-id-links-completion-and-result-reaches-workflow-close"
GROUP = "lambda_tasks"
SERVICES = ["iam", "lambda", "logs", "swf"]

_LAMBDA_INVOKE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaRole"
_BASIC_EXEC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_FUNCTION_INPUT = json.dumps({"n": 21})
_EXPECTED_RESULT_VALUE = {"doubled": 42}
_LOG_MARKER = "sim2real-lambda-task-doubled=42"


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


_SHARED_DOMAIN = "sim2real-swf-shared"


def _shared_domain(swf) -> str:
    """The account's shared SWF domain, registered if absent and never deprecated: SWF has no
    DeleteDomain, and a deprecated domain counts toward the registered-domain quota."""
    try:
        status = swf.describe_domain(name=_SHARED_DOMAIN)["domainInfo"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise
        status = None
    try:
        if status is None:
            swf.register_domain(
                name=_SHARED_DOMAIN,
                workflowExecutionRetentionPeriodInDays="1",
                tags=[{"key": "sim2real:infra", "value": "swf-shared"}],
            )
        elif status == "DEPRECATED":
            swf.undeprecate_domain(name=_SHARED_DOMAIN)
    except ClientError as exc:
        # A concurrent run registered or restored it first.
        if exc.response["Error"]["Code"] != "DomainAlreadyExistsFault":
            raise
    return _SHARED_DOMAIN


def _delete_workflow_type(swf, domain: str, type_ref: dict) -> None:
    """Teardown: deprecate then delete a workflow type the shared domain would otherwise keep;
    already deprecated or gone is fine."""
    try:
        swf.deprecate_workflow_type(domain=domain, workflowType=type_ref)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("TypeDeprecatedFault", "UnknownResourceFault"):
            raise
    try:
        swf.delete_workflow_type(domain=domain, workflowType=type_ref)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise


def _zip(code: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", code)
    return buf.getvalue()


def _create_function_execution_role(ctx):
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-lamtask-fnrole-")
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    })
    role = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=trust,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC_EXEC_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC_EXEC_POLICY), "NoSuchEntity"
    ))
    return role["Arn"]


def _create_swf_lambda_role(ctx):
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-lamtask-invrole-")
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "swf.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    })
    role = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=trust,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_LAMBDA_INVOKE_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_LAMBDA_INVOKE_POLICY), "NoSuchEntity"
    ))
    return role["Arn"]


def _create_function(lam, **kwargs):
    deadline = time.monotonic() + 90.0
    while True:
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response.get("Error", {})
            not_ready = (
                err.get("Code") == "InvalidParameterValueException"
                and "cannot be assumed" in err.get("Message", "")
            )
            if not not_ready or time.monotonic() > deadline:
                raise
            time.sleep(3)


def _wait_active(lam, fn: str, timeout_s: float = 90.0) -> None:
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = lam.get_function_configuration(FunctionName=fn)
        if last["State"] == "Failed":
            raise AssertionError(f"function {fn} entered Failed: {last.get('StateReason')!r}")
        if last["State"] == "Active":
            return
        time.sleep(1.5)
    raise AssertionError(f"{fn} did not become Active within {timeout_s}s; last={last!r}")


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent.

    A Lambda invocation's buffered log stream can flush after delete_log_group and recreate
    the group, so one delete is not a teardown: re-delete until it stops coming back.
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
                    f"log group {name!r} still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _poll_decision_task(swf, domain: str, task_list: str, deadline: float):
    """Poll until a decision task's taskToken and its full event page set are in hand."""
    token = None
    events: list = []
    next_token = None
    while True:
        if time.monotonic() > deadline:
            raise AssertionError(f"no decision task arrived on task list {task_list!r} before the deadline")
        kwargs = {"domain": domain, "taskList": {"name": task_list}, "maximumPageSize": 100}
        if next_token:
            kwargs["nextPageToken"] = next_token
        page = swf.poll_for_decision_task(**kwargs)
        page_token = page.get("taskToken")
        if token is None:
            if not page_token:
                continue
            token = page_token
        events.extend(page.get("events", []))
        next_token = page.get("nextPageToken")
        if not next_token:
            return token, events


def _filter_log_events(logs, log_group: str, pattern: str, deadline: float):
    while True:
        try:
            page = logs.filter_log_events(logGroupName=log_group, filterPattern=f'"{pattern}"')
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or time.monotonic() > deadline:
                raise
            time.sleep(2)
            continue
        if page["events"]:
            return page["events"]
        if time.monotonic() > deadline:
            return []
        time.sleep(2)


@tags(
    "axis:happy-path", "dp:api", "plane:data", "cap:c3", "cap:c4",
    "concern:data-plane", "concern:representation",
)
def run(ctx) -> None:
    """A ScheduleLambdaFunction decision's LambdaFunctionCompleted event names its own
    LambdaFunctionScheduled event as scheduledEventId, and the result a decider closes the
    workflow on reaches WorkflowExecutionCompleted.result unchanged.

    Reference: https://docs.aws.amazon.com/amazonswf/latest/developerguide/lambda-task.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    swf = ctx.client("swf")

    fn_role_arn = _create_function_execution_role(ctx)
    swf_role_arn = _create_swf_lambda_role(ctx)

    fn = ctx.unique_name("sim2real-behav-lamtask-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    handler_code = (
        "def handler(event, context):\n"
        "    doubled = event['n'] * 2\n"
        f"    print('{_LOG_MARKER}')\n"
        "    return {'doubled': doubled}\n"
    )
    _create_function(
        lam,
        FunctionName=fn,
        Runtime="python3.12",
        Handler="index.handler",
        Role=fn_role_arn,
        Code={"ZipFile": _zip(handler_code)},
        MemorySize=128,
        Timeout=20,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    _wait_active(lam, fn)

    domain = _shared_domain(swf)

    wf_type_name = ctx.unique_name("sim2real-behav-lamtask-wft-")
    wf_type_version = "1.0"
    swf.register_workflow_type(
        domain=domain, name=wf_type_name, version=wf_type_version,
        defaultTaskStartToCloseTimeout="30", defaultExecutionStartToCloseTimeout="300",
        defaultChildPolicy="TERMINATE",
    )
    wf_type = {"name": wf_type_name, "version": wf_type_version}
    ctx.on_cleanup(lambda: _delete_workflow_type(swf, domain, wf_type))

    task_list = ctx.unique_name("sim2real-behav-lamtask-tl-")
    workflow_id = ctx.unique_name("sim2real-behav-lamtask-wf-")

    # fixed-wait: IAM propagation head start for the freshly attached invoke role, paired
    # with the bounded StartLambdaFunctionFailed(ASSUME_ROLE_FAILED) retry loop below.
    time.sleep(10)

    start = swf.start_workflow_execution(
        domain=domain, workflowId=workflow_id,
        workflowType={"name": wf_type_name, "version": wf_type_version},
        taskList={"name": task_list},
        lambdaRole=swf_role_arn,
        executionStartToCloseTimeout="300", taskStartToCloseTimeout="30",
    )
    run_id = start["runId"]
    ctx.on_cleanup(_teardown(
        lambda: swf.terminate_workflow_execution(domain=domain, workflowId=workflow_id, runId=run_id),
        "UnknownResourceFault",
    ))

    overall_deadline = time.monotonic() + 180.0
    token, _ = _poll_decision_task(swf, domain, task_list, overall_deadline)

    scheduled = None
    completed_attrs = None
    attempt = 0
    while completed_attrs is None:
        attempt += 1
        lambda_task_id = f"sim2real-lt-{attempt}"
        swf.respond_decision_task_completed(
            taskToken=token,
            decisions=[{
                "decisionType": "ScheduleLambdaFunction",
                "scheduleLambdaFunctionDecisionAttributes": {
                    "id": lambda_task_id, "name": fn, "input": _FUNCTION_INPUT,
                    "startToCloseTimeout": "60",
                },
            }],
        )
        token, events = _poll_decision_task(swf, domain, task_list, overall_deadline)

        scheduled = next(
            (e for e in events if e["eventType"] == "LambdaFunctionScheduled"
             and e["lambdaFunctionScheduledEventAttributes"]["id"] == lambda_task_id),
            None,
        )
        assert scheduled is not None, (
            f"no LambdaFunctionScheduled event for task id {lambda_task_id!r}; "
            f"saw event types {[e['eventType'] for e in events]!r}"
        )

        completed = next(
            (e for e in events if e["eventType"] == "LambdaFunctionCompleted"
             and e["lambdaFunctionCompletedEventAttributes"]["scheduledEventId"] == scheduled["eventId"]),
            None,
        )
        if completed is not None:
            completed_attrs = completed["lambdaFunctionCompletedEventAttributes"]
            break

        start_failed = next(
            (e for e in events if e["eventType"] == "StartLambdaFunctionFailed"
             and e["startLambdaFunctionFailedEventAttributes"]["scheduledEventId"] == scheduled["eventId"]),
            None,
        )
        assert start_failed is not None, (
            f"the Lambda task neither completed nor failed to start; saw event types "
            f"{[e['eventType'] for e in events]!r}"
        )
        cause = start_failed["startLambdaFunctionFailedEventAttributes"].get("cause")
        assert cause == "ASSUME_ROLE_FAILED", (
            f"the Lambda task failed to start for a reason other than IAM propagation: "
            f"{start_failed['startLambdaFunctionFailedEventAttributes']!r}"
        )
        if time.monotonic() > overall_deadline:
            raise AssertionError(
                f"the swf.amazonaws.com invoke role kept failing to assume past the deadline: "
                f"{start_failed['startLambdaFunctionFailedEventAttributes']!r}"
            )

    assert completed_attrs["scheduledEventId"] == scheduled["eventId"], (
        f"LambdaFunctionCompleted.scheduledEventId was {completed_attrs['scheduledEventId']!r}, "
        f"expected its own LambdaFunctionScheduled event id {scheduled['eventId']!r}"
    )

    result = completed_attrs["result"]
    assert json.loads(result) == _EXPECTED_RESULT_VALUE, (
        f"LambdaFunctionCompleted.result was {result!r}, expected the function's own return "
        f"value {_EXPECTED_RESULT_VALUE!r}"
    )

    # Independent corroboration that the function actually ran with this input: its own
    # CloudWatch Logs output, not Amazon SWF's self-reported history.
    log_deadline = time.monotonic() + 60.0
    log_hits = _filter_log_events(logs, f"/aws/lambda/{fn}", _LOG_MARKER, log_deadline)
    assert log_hits, f"the function's CloudWatch Logs carry no record of marker {_LOG_MARKER!r}"

    swf.respond_decision_task_completed(
        taskToken=token,
        decisions=[{
            "decisionType": "CompleteWorkflowExecution",
            "completeWorkflowExecutionDecisionAttributes": {"result": result},
        }],
    )

    close_deadline = time.monotonic() + 60.0
    info = None
    while time.monotonic() < close_deadline:
        info = swf.describe_workflow_execution(
            domain=domain, execution={"workflowId": workflow_id, "runId": run_id}
        )["executionInfo"]
        if info["executionStatus"] == "CLOSED":
            break
        time.sleep(2)
    assert info is not None and info["executionStatus"] == "CLOSED", (
        f"workflow execution did not close within 60s; last seen {info!r}"
    )
    assert info["closeStatus"] == "COMPLETED", f"closeStatus was {info['closeStatus']!r}, expected 'COMPLETED'"

    history: list = []
    next_token = None
    while True:
        kwargs = {
            "domain": domain, "execution": {"workflowId": workflow_id, "runId": run_id},
            "maximumPageSize": 100,
        }
        if next_token:
            kwargs["nextPageToken"] = next_token
        page = swf.get_workflow_execution_history(**kwargs)
        history.extend(page["events"])
        next_token = page.get("nextPageToken")
        if not next_token:
            break

    wf_completed = next((e for e in history if e["eventType"] == "WorkflowExecutionCompleted"), None)
    assert wf_completed is not None, (
        f"no WorkflowExecutionCompleted event in history; saw {[e['eventType'] for e in history]!r}"
    )
    wf_result = wf_completed["workflowExecutionCompletedEventAttributes"]["result"]
    assert wf_result == result, (
        f"WorkflowExecutionCompleted.result was {wf_result!r}, expected the exact "
        f"LambdaFunctionCompleted.result {result!r} the closing decision carried forward"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
