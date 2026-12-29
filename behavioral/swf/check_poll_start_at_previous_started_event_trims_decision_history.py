"""poll-start-at-previous-started-event-trims-decision-history."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "poll-start-at-previous-started-event-trims-decision-history"
GROUP = "decision-tasks"
SERVICES = ["swf"]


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


def _drop_type(swf, domain: str, wf_type: dict) -> None:
    try:
        swf.deprecate_workflow_type(domain=domain, workflowType=wf_type)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "TypeDeprecatedFault":
            raise
    swf.delete_workflow_type(domain=domain, workflowType=wf_type)


def _complete(swf, token: str, *decisions: dict) -> None:
    swf.respond_decision_task_completed(taskToken=token, decisions=list(decisions))


def _marker(name: str) -> dict:
    return {"decisionType": "RecordMarker", "recordMarkerDecisionAttributes": {"markerName": name}}


def _shaped(value, what: str, longest: int) -> str:
    """``value`` asserted to be a string of 1 to ``longest`` characters, the model's bound."""
    assert isinstance(value, str) and 1 <= len(value) <= longest, (
        f"{what} was {value!r}, expected a string of 1 to {longest} characters"
    )
    return value


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """PollForDecisionTask with startAtPreviousStartedEvent returns only the events timestamped at or
    after the previous DecisionTaskStarted, while the same poll without it returns the whole history.

    Reference: https://docs.aws.amazon.com/amazonswf/latest/apireference/API_PollForDecisionTask.html
    """
    # A decision poll may hold the connection for 60 s.
    swf = ctx.client("swf", config=Config(read_timeout=75, retries={"max_attempts": 2}))
    domain = ctx.unique_name("sim2real-swf-prevst-")
    swf.register_domain(
        name=domain,
        workflowExecutionRetentionPeriodInDays="1",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: swf.deprecate_domain(name=domain), "UnknownResourceFault"))
    wf_type = {"name": ctx.unique_name("sim2real-prevst-wf-"), "version": "1"}
    swf.register_workflow_type(
        domain=domain,
        defaultTaskStartToCloseTimeout="120",
        defaultExecutionStartToCloseTimeout="600",
        defaultChildPolicy="TERMINATE",
        **wf_type,
    )
    ctx.on_cleanup(_teardown(lambda: _drop_type(swf, domain, wf_type), "UnknownResourceFault"))

    task_list = {"name": ctx.unique_name("sim2real-prevst-tl-")}
    workflow_id = ctx.unique_name("sim2real-prevst-run-")
    run_id = swf.start_workflow_execution(
        domain=domain, workflowId=workflow_id, workflowType=wf_type, taskList=task_list,
        input="begin",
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

    # Two decisions, each followed by a signal, so the history holds several decision rounds.
    first = swf.poll_for_decision_task(domain=domain, taskList=task_list)
    _shaped(first.get("taskToken"), "the first decision task token", 1024)
    _complete(swf, first["taskToken"], _marker("round-1"))
    swf.signal_workflow_execution(
        domain=domain, workflowId=workflow_id, runId=run_id, signalName="go-2"
    )
    whole = swf.poll_for_decision_task(domain=domain, taskList=task_list)
    _shaped(whole.get("taskToken"), "the second decision task token", 1024)
    assert "nextPageToken" not in whole, "a short history came back paged"
    assert [e["eventId"] for e in whole["events"]] == list(range(1, whole["startedEventId"] + 1)), (
        f"without the flag the poll returned event ids {[e['eventId'] for e in whole['events']]!r}, "
        f"expected 1..{whole['startedEventId']}"
    )
    _complete(swf, whole["taskToken"], _marker("round-2"))
    swf.signal_workflow_execution(
        domain=domain, workflowId=workflow_id, runId=run_id, signalName="go-3"
    )

    trimmed = swf.poll_for_decision_task(
        domain=domain, taskList=task_list, startAtPreviousStartedEvent=True
    )
    _shaped(trimmed.get("taskToken"), "the third decision task token", 1024)
    previous = trimmed["previousStartedEventId"]
    assert previous == whole["startedEventId"], (
        f"previousStartedEventId was {previous!r}, expected {whole['startedEventId']!r}"
    )

    history = swf.get_workflow_execution_history(
        domain=domain, execution=execution, maximumPageSize=1000
    )["events"]
    upto = [e for e in history if e["eventId"] <= trimmed["startedEventId"]]
    anchor = next(e for e in upto if e["eventId"] == previous)
    assert anchor["eventType"] == "DecisionTaskStarted", (
        f"event {previous} is {anchor['eventType']!r}, expected DecisionTaskStarted"
    )
    expected = [e["eventId"] for e in upto if e["eventTimestamp"] >= anchor["eventTimestamp"]]
    got = [e["eventId"] for e in trimmed["events"]]
    assert got == expected, (
        f"startAtPreviousStartedEvent returned event ids {got!r}, expected {expected!r} "
        f"(those at or after event {previous}'s timestamp)"
    )
    assert got[0] > 1 and previous in got, (
        f"the trimmed history {got!r} does not start after the opening events at event {previous}"
    )
    kinds = [e["eventType"] for e in trimmed["events"] if e["eventId"] > previous]
    assert kinds == [
        "DecisionTaskCompleted", "MarkerRecorded", "WorkflowExecutionSignaled",
        "DecisionTaskScheduled", "DecisionTaskStarted",
    ], f"events after the previous start were {kinds!r}"

    _complete(
        swf,
        trimmed["taskToken"],
        {
            "decisionType": "CompleteWorkflowExecution",
            "completeWorkflowExecutionDecisionAttributes": {"result": "done"},
        },
    )
    info = swf.describe_workflow_execution(domain=domain, execution=execution)["executionInfo"]
    assert (info["executionStatus"], info.get("closeStatus")) == ("CLOSED", "COMPLETED"), (
        f"the execution is {info['executionStatus']!r}/{info.get('closeStatus')!r}, "
        "expected CLOSED/COMPLETED"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
