"""lambda-task-start-to-close-timeout-records-timed-out."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-task-start-to-close-timeout-records-timed-out"
GROUP = "lambda-task"
SERVICES = ["lambda", "swf"]

_SOURCE = """
import time

def handler(event, context):
    time.sleep(event["pause"])
    return {"echo": event["nonce"], "paused": event["pause"]}
"""

# The slow task sleeps well past its SWF start-to-close timeout but inside the function timeout.
_SLOW_PAUSE_S = 12
_SWF_TIMEOUT_S = "3"
_OUTCOMES = frozenset({
    "LambdaFunctionCompleted", "LambdaFunctionFailed", "LambdaFunctionTimedOut",
})


def _drop(undo, *absent: str):
    """Teardown calling ``undo``; only the ``absent`` codes mean it is already gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("pause.py", _SOURCE)
    return buf.getvalue()


def _role(ctx, iam, service: str, inline: dict | None) -> tuple:
    name = ctx.unique_name("sim2real-swfl-")
    statement = {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
    if inline is not None:
        statement["Condition"] = {"StringEquals": {"aws:SourceAccount": ctx.account}}
    trust = {"Version": "2012-10-17", "Statement": [statement]}
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if inline is not None:
        iam.put_role_policy(RoleName=name, PolicyName="invoke", PolicyDocument=json.dumps(inline))
        ctx.on_cleanup(
            _drop(
                lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke"),
                "NoSuchEntity",
            )
        )
    return name, arn


def _function(ctx, lam, role_arn: str) -> tuple:
    """Create the function, retrying while its brand-new role is not yet assumable."""
    name = ctx.unique_name("sim2real-swf-pause-")
    delay = 2.0
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.12",
                Role=role_arn,
                Handler="pause.handler",
                Code={"ZipFile": _zip()},
                Timeout=30,
                MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    ctx.on_cleanup(
        _drop(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return name, arn


def _history(swf, domain: str, execution: dict) -> list:
    pages = swf.get_paginator("get_workflow_execution_history").paginate(
        domain=domain, execution=execution
    )
    return [e for p in pages for e in p["events"]]


def _scheduled(events: list, task_id: str):
    for event in events:
        if event["eventType"] == "LambdaFunctionScheduled":
            if event["lambdaFunctionScheduledEventAttributes"]["id"] == task_id:
                return event
    return None


def _ending(events: list, scheduled_id: int) -> list:
    """Outcome events of the Lambda task scheduled as event ``scheduled_id``."""
    found = []
    for event in events:
        if event["eventType"] in _OUTCOMES:
            key = event["eventType"][0].lower() + event["eventType"][1:] + "EventAttributes"
            if event[key]["scheduledEventId"] == scheduled_id:
                found.append(event)
    return found


def _refusals(events: list, task_id: str) -> list:
    """Events recording that SWF could not schedule, start or invoke the Lambda task ``task_id``.

    The handler itself never raises, so an AWSLambdaException failure is SWF's invoke refused.
    """
    sched = _scheduled(events, task_id)
    found = []
    for event in events:
        if event["eventType"] == "ScheduleLambdaFunctionFailed":
            if event["scheduleLambdaFunctionFailedEventAttributes"]["id"] == task_id:
                found.append(event)
        elif event["eventType"] == "StartLambdaFunctionFailed" and sched is not None:
            attrs = event["startLambdaFunctionFailedEventAttributes"]
            if attrs.get("scheduledEventId") == sched["eventId"]:
                found.append(event)
        elif event["eventType"] == "LambdaFunctionFailed" and sched is not None:
            attrs = event["lambdaFunctionFailedEventAttributes"]
            if attrs["scheduledEventId"] == sched["eventId"] and (
                attrs.get("reason") == "AWSLambdaException"
            ):
                found.append(event)
    return found


def _schedule(task_id: str, fn_name: str, pause: int, nonce: str, timeout: str) -> dict:
    return {
        "decisionType": "ScheduleLambdaFunction",
        "scheduleLambdaFunctionDecisionAttributes": {
            "id": task_id,
            "name": fn_name,
            "input": json.dumps({"pause": pause, "nonce": nonce}),
            "startToCloseTimeout": timeout,
        },
    }


@tags(
    "axis:negative-delivery", "cap:c3", "cap:c4", "concern:data-plane",
    "concern:negative-classes", "dp:api", "plane:data",
)
def run(ctx) -> None:
    """A Lambda task outliving its startToCloseTimeout is recorded as LambdaFunctionTimedOut
    (START_TO_CLOSE) linked to its scheduled and started events, and its late result never
    reaches the history, while a prompt task on the same function completes with its output.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    swf = ctx.client("swf", config=Config(read_timeout=75, retries={"max_attempts": 2}))

    # The function's own role grants nothing; the function needs no AWS access.
    _, exec_arn = _role(ctx, iam, "lambda.amazonaws.com", None)
    fn_name, fn_arn = _function(ctx, lam, exec_arn)
    invoke = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}],
    }
    _, swf_role_arn = _role(ctx, iam, "swf.amazonaws.com", invoke)

    domain = ctx.unique_name("sim2real-swf-lto-")
    task_list = ctx.unique_name("sim2real-tl-")
    wf_type = {"name": "sim2real-lambda-timeout", "version": "1"}
    swf.register_domain(
        name=domain,
        workflowExecutionRetentionPeriodInDays="1",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    # Domains have no delete; deprecation retires one.
    ctx.on_cleanup(_drop(lambda: swf.deprecate_domain(name=domain), "DomainDeprecatedFault"))
    swf.register_workflow_type(
        domain=domain,
        name=wf_type["name"],
        version=wf_type["version"],
        defaultTaskList={"name": task_list},
        defaultTaskStartToCloseTimeout="240",
        defaultExecutionStartToCloseTimeout="900",
        defaultChildPolicy="TERMINATE",
    )
    ctx.on_cleanup(
        _drop(
            lambda: swf.deprecate_workflow_type(domain=domain, workflowType=wf_type),
            "TypeDeprecatedFault",
        )
    )
    workflow_id = ctx.unique_name("sim2real-lto-")
    run_id = swf.start_workflow_execution(
        domain=domain, workflowId=workflow_id, workflowType=wf_type, lambdaRole=swf_role_arn
    )["runId"]
    ctx.on_cleanup(
        _drop(
            lambda: swf.terminate_workflow_execution(domain=domain, workflowId=workflow_id),
            "UnknownResourceFault",
        )
    )
    execution = {"workflowId": workflow_id, "runId": run_id}
    nonce = ctx.unique_name("n-")

    # Each round schedules whichever task has no live attempt; a start refused while the new
    # SWF role propagates (no API reports it effective) is retried a bounded number of times.
    plan = {"prompt": (0, "60"), "slow": (_SLOW_PAUSE_S, _SWF_TIMEOUT_S)}
    attempt_ids = {"prompt": "prompt-0", "slow": "slow-0"}
    decisions = [_schedule(attempt_ids[k], fn_name, p, nonce, t) for k, (p, t) in plan.items()]
    token = None
    first_send = None
    for round_no in range(24):
        deadline = time.monotonic() + 150
        while True:
            token = swf.poll_for_decision_task(
                domain=domain, taskList={"name": task_list}, identity="lambda-decider"
            ).get("taskToken")
            if token or time.monotonic() > deadline:
                break
        assert token, f"no decision task arrived in round {round_no}"
        events = _history(swf, domain, execution)
        retry = []
        for key, current in attempt_ids.items():
            hit = _refusals(events, current)
            if hit:
                assert int(current.split("-")[-1]) < 9, f"{key} task never ran: {hit!r}"
                attempt_ids[key] = f"{key}-{int(current.split('-')[-1]) + 1}"
                pause, timeout = plan[key]
                retry.append(_schedule(attempt_ids[key], fn_name, pause, nonce, timeout))
        if not decisions and retry:
            # fixed-wait: IAM propagation exposes no condition to poll; the bounded retry decides.
            time.sleep(2)
            decisions = retry
        sched = {k: _scheduled(events, v) for k, v in attempt_ids.items()}
        done = {
            k: (_ending(events, s["eventId"]) if s else []) for k, s in sched.items()
        }
        if done["prompt"] and done["slow"]:
            break
        if first_send is None and decisions:
            first_send = time.monotonic()
        swf.respond_decision_task_completed(taskToken=token, decisions=decisions)
        token = None
        decisions = []
    else:
        raise AssertionError(f"Lambda tasks never reached an outcome: {attempt_ids!r}")
    # The prompt task's round trip calibrates how long a late result could take to land.
    latency = time.monotonic() - (first_send or time.monotonic())

    prompt_end = done["prompt"]
    assert [e["eventType"] for e in prompt_end] == ["LambdaFunctionCompleted"], (
        f"prompt task outcome {prompt_end!r}"
    )
    output = json.loads(prompt_end[0]["lambdaFunctionCompletedEventAttributes"]["result"])
    assert output == {"echo": nonce, "paused": 0}, f"prompt task result {output!r}"

    slow_end = done["slow"]
    assert [e["eventType"] for e in slow_end] == ["LambdaFunctionTimedOut"], (
        f"slow task outcome {slow_end!r}"
    )
    tattrs = slow_end[0]["lambdaFunctionTimedOutEventAttributes"]
    assert tattrs.get("timeoutType") == "START_TO_CLOSE", f"timeout attributes {tattrs!r}"
    slow_sched = sched["slow"]["eventId"]
    started = [
        e for e in events
        if e["eventType"] == "LambdaFunctionStarted"
        and e["lambdaFunctionStartedEventAttributes"]["scheduledEventId"] == slow_sched
    ]
    assert len(started) == 1, f"slow task started {len(started)} times"
    assert tattrs["startedEventId"] == started[0]["eventId"], (
        f"timed-out event names started event {tattrs['startedEventId']!r}, "
        f"the slow task started as {started[0]['eventId']!r}"
    )

    # Hold the decision task while the slow invocation finishes on its own; its result must
    # never be recorded against the timed-out task.
    window = max(_SLOW_PAUSE_S + 10.0, 3 * latency)
    hold_until = time.monotonic() + window
    late = []
    while True:
        late = [e for e in _ending(_history(swf, domain, execution), slow_sched)
                if e["eventType"] != "LambdaFunctionTimedOut"]
        if late or time.monotonic() >= hold_until:
            break
        time.sleep(2)
    assert late == [], f"a result was recorded after the timeout: {late!r}"

    swf.respond_decision_task_completed(
        taskToken=token,
        decisions=[{
            "decisionType": "CompleteWorkflowExecution",
            "completeWorkflowExecutionDecisionAttributes": {"result": output["echo"]},
        }],
    )
    poll_end = time.monotonic() + 60
    while True:
        info = swf.describe_workflow_execution(domain=domain, execution=execution)
        if info["executionInfo"]["executionStatus"] == "CLOSED" or time.monotonic() > poll_end:
            break
        time.sleep(1)
    assert info["executionInfo"].get("closeStatus") == "COMPLETED", f"workflow: {info!r}"
    assert info["openCounts"]["openLambdaFunctions"] == 0, f"open counts {info['openCounts']!r}"
    final = _ending(_history(swf, domain, execution), slow_sched)
    assert [e["eventType"] for e in final] == ["LambdaFunctionTimedOut"], (
        f"slow task outcomes in the closed history: {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
