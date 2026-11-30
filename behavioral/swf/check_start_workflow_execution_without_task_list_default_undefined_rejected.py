"""start-workflow-execution-without-task-list-default-undefined-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-workflow-execution-without-task-list-default-undefined-rejected"
GROUP = "execution"
SERVICES = ["swf"]

_DOMAIN = "sim2real-swf-shared"
_VERSION = "v1"


def _adopt_domain(swf) -> str:
    """Register the reusable domain when missing and restore it when deprecated; SWF never deletes one."""
    try:
        state = swf.describe_domain(name=_DOMAIN)["domainInfo"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise
        state = "ABSENT"
    try:
        if state == "ABSENT":
            swf.register_domain(
                name=_DOMAIN, workflowExecutionRetentionPeriodInDays="1",
                tags=[{"key": "sim2real", "value": CHECK}],
            )
        elif state == "DEPRECATED":
            swf.undeprecate_domain(name=_DOMAIN)
    except ClientError as exc:
        # another run got there first
        if exc.response["Error"]["Code"] != "DomainAlreadyExistsFault":
            raise
    return _DOMAIN


def _retire_type(swf, domain, wf_type) -> None:
    """Deprecate then delete a workflow type; a type already gone is fine."""
    try:
        swf.deprecate_workflow_type(domain=domain, workflowType=wf_type)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("TypeDeprecatedFault", "UnknownResourceFault"):
            raise
    try:
        swf.delete_workflow_type(domain=domain, workflowType=wf_type)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise


def _end_run(swf, domain, workflow_id, run_id) -> None:
    try:
        swf.terminate_workflow_execution(domain=domain, workflowId=workflow_id, runId=run_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise


def _open_runs(swf, domain, workflow_id) -> list:
    """Every open execution with this workflow id, following page tokens."""
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
    found, token = [], None
    while True:
        kwargs = {
            "domain": domain,
            "startTimeFilter": {"oldestDate": since},
            "executionFilter": {"workflowId": workflow_id},
        }
        if token:
            kwargs["nextPageToken"] = token
        page = swf.list_open_workflow_executions(**kwargs)
        found.extend(page["executionInfos"])
        token = page.get("nextPageToken")
        if not token:
            return found


def _refusal(call):
    """(code, message) of the refused call; raises if the call was accepted."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted when a refusal was expected: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A start that omits taskList for a type registered with no default task list fails with
    DefaultUndefinedFault and opens no execution; the same start naming a task list opens one.

    Reference: https://docs.aws.amazon.com/amazonswf/latest/apireference/API_StartWorkflowExecution.html
    """
    swf = ctx.client("swf")
    domain = _adopt_domain(swf)
    wf_type = {"name": ctx.unique_name("sim2real-nodeftl-"), "version": _VERSION}
    # every default except the task list, so the task list is the one missing parameter
    swf.register_workflow_type(
        domain=domain,
        name=wf_type["name"],
        version=wf_type["version"],
        defaultChildPolicy="TERMINATE",
        defaultTaskStartToCloseTimeout="30",
        defaultExecutionStartToCloseTimeout="300",
    )
    ctx.on_cleanup(lambda: _retire_type(swf, domain, wf_type))

    workflow_id = ctx.unique_name("sim2real-nodeftl-wf-")

    def _start_bare():
        out = swf.start_workflow_execution(domain=domain, workflowId=workflow_id, workflowType=wf_type)
        ctx.on_cleanup(lambda rid=out["runId"]: _end_run(swf, domain, workflow_id, rid))
        return out

    got = _refusal(_start_bare)
    assert got == ("DefaultUndefinedFault", "taskList"), f"refused start answered {got!r}"
    assert _open_runs(swf, domain, workflow_id) == [], "the refused start left an open execution"

    task_list = ctx.unique_name("sim2real-nodeftl-tl-")
    run_id = swf.start_workflow_execution(
        domain=domain, workflowId=workflow_id, workflowType=wf_type, taskList={"name": task_list}
    )["runId"]
    ctx.on_cleanup(lambda: _end_run(swf, domain, workflow_id, run_id))

    deadline = time.monotonic() + 60
    runs = _open_runs(swf, domain, workflow_id)
    while [r["execution"]["runId"] for r in runs] != [run_id] and time.monotonic() < deadline:
        time.sleep(2)
        runs = _open_runs(swf, domain, workflow_id)
    assert [r["execution"]["runId"] for r in runs] == [run_id], (
        f"open executions for the workflow id were {runs!r}, expected only the accepted start"
    )
    config = swf.describe_workflow_execution(
        domain=domain, execution={"workflowId": workflow_id, "runId": run_id}
    )["executionConfiguration"]
    assert config["taskList"] == {"name": task_list}, f"execution task list was {config['taskList']!r}"
    assert config["childPolicy"] == "TERMINATE", f"inherited child policy was {config['childPolicy']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
