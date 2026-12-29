"""respond-activity-task-failed-reason-over-limit-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "respond-activity-task-failed-reason-over-limit-rejected"
GROUP = "activity-tasks"
SERVICES = ["swf"]

_REASON_MAX = 256


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; anything but the named not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _retire(deprecate, delete, deprecated_code: str) -> None:
    try:
        deprecate()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != deprecated_code:
            raise
    delete()


def _failures(swf, domain: str, execution: dict) -> list:
    events = swf.get_workflow_execution_history(
        domain=domain, execution=execution, maximumPageSize=1000
    )["events"]
    return [
        e["activityTaskFailedEventAttributes"]
        for e in events
        if e["eventType"] == "ActivityTaskFailed"
    ]


def _shaped(value, what: str, longest: int) -> str:
    """``value`` asserted to be a string of 1 to ``longest`` characters, the model's bound."""
    assert isinstance(value, str) and 1 <= len(value) <= longest, (
        f"{what} was {value!r}, expected a string of 1 to {longest} characters"
    )
    return value


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """RespondActivityTaskFailed refuses a 257-character reason with ValidationException and leaves the
    task open; the same task then fails with a 256-character reason, recorded intact in the history.

    Reference: https://docs.aws.amazon.com/amazonswf/latest/apireference/API_RespondActivityTaskFailed.html
    """
    # Decision and activity polls may hold the connection for 60 s.
    swf = ctx.client("swf", config=Config(read_timeout=75, retries={"max_attempts": 2}))
    domain = ctx.unique_name("sim2real-swf-rsnmax-")
    swf.register_domain(
        name=domain,
        workflowExecutionRetentionPeriodInDays="1",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: swf.deprecate_domain(name=domain), "UnknownResourceFault"))
    wf_type = {"name": ctx.unique_name("sim2real-rsnmax-wf-"), "version": "1"}
    swf.register_workflow_type(
        domain=domain,
        defaultTaskStartToCloseTimeout="120",
        defaultExecutionStartToCloseTimeout="600",
        defaultChildPolicy="TERMINATE",
        **wf_type,
    )
    ctx.on_cleanup(
        _teardown(
            lambda: _retire(
                lambda: swf.deprecate_workflow_type(domain=domain, workflowType=wf_type),
                lambda: swf.delete_workflow_type(domain=domain, workflowType=wf_type),
                "TypeDeprecatedFault",
            ),
            "UnknownResourceFault",
        )
    )
    act_type = {"name": ctx.unique_name("sim2real-rsnmax-act-"), "version": "1"}
    swf.register_activity_type(domain=domain, **act_type)
    ctx.on_cleanup(
        _teardown(
            lambda: _retire(
                lambda: swf.deprecate_activity_type(domain=domain, activityType=act_type),
                lambda: swf.delete_activity_type(domain=domain, activityType=act_type),
                "TypeDeprecatedFault",
            ),
            "UnknownResourceFault",
        )
    )

    decider_list = {"name": ctx.unique_name("sim2real-rsnmax-dl-")}
    worker_list = {"name": ctx.unique_name("sim2real-rsnmax-wl-")}
    workflow_id = ctx.unique_name("sim2real-rsnmax-run-")
    run_id = swf.start_workflow_execution(
        domain=domain, workflowId=workflow_id, workflowType=wf_type, taskList=decider_list
    )["runId"]
    ctx.on_cleanup(
        _teardown(
            lambda: swf.terminate_workflow_execution(
                domain=domain, workflowId=workflow_id, runId=run_id
            ),
            "UnknownResourceFault",
        )
    )
    _shaped(run_id, "the started runId", 64)
    execution = {"workflowId": workflow_id, "runId": run_id}

    opening = swf.poll_for_decision_task(domain=domain, taskList=decider_list)
    _shaped(opening.get("taskToken"), "the opening decision task token", 1024)
    swf.respond_decision_task_completed(
        taskToken=opening["taskToken"],
        decisions=[
            {
                "decisionType": "ScheduleActivityTask",
                "scheduleActivityTaskDecisionAttributes": {
                    "activityType": act_type,
                    "activityId": "ship-order",
                    "taskList": worker_list,
                    "scheduleToCloseTimeout": "300",
                    "scheduleToStartTimeout": "120",
                    "startToCloseTimeout": "120",
                    "heartbeatTimeout": "NONE",
                },
            }
        ],
    )
    task = swf.poll_for_activity_task(domain=domain, taskList=worker_list)
    _shaped(task.get("taskToken"), "the activity task token", 1024)

    too_long = "r" * (_REASON_MAX + 1)
    got = _refusal(
        lambda: swf.respond_activity_task_failed(taskToken=task["taskToken"], reason=too_long)
    )
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'reason' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_REASON_MAX}",
    )
    assert got == expected, f"a {len(too_long)}-character reason gave {got!r}"
    assert _failures(swf, domain, execution) == [], "the refused failure was recorded in the history"
    open_tasks = swf.describe_workflow_execution(domain=domain, execution=execution)["openCounts"][
        "openActivityTasks"
    ]
    assert open_tasks == 1, f"openActivityTasks was {open_tasks} after the refusal, expected 1"

    at_limit = "q" * _REASON_MAX
    swf.respond_activity_task_failed(taskToken=task["taskToken"], reason=at_limit)
    recorded = _failures(swf, domain, execution)
    assert [f.get("reason") for f in recorded] == [at_limit], (
        f"the history recorded reasons of lengths {[len(f.get('reason', '')) for f in recorded]!r}, "
        f"expected one of {_REASON_MAX}"
    )
    open_tasks = swf.describe_workflow_execution(domain=domain, execution=execution)["openCounts"][
        "openActivityTasks"
    ]
    assert open_tasks == 0, f"openActivityTasks was {open_tasks} after the failure, expected 0"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
