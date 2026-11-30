"""poll-for-decision-task-outside-permitted-task-list-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "poll-for-decision-task-outside-permitted-task-list-rejected"
GROUP = "authorization"
SERVICES = ["swf"]

_DOMAIN = "sim2real-swf-shared"
_VERSION = "v1"
# codes a fresh access key or a fresh inline policy answers with before IAM has caught up
_NOT_YET_EFFECTIVE = ("UnrecognizedClientException", "InvalidClientTokenId", "AccessDeniedException")
_POLL_CONFIG = Config(read_timeout=75, retries={"max_attempts": 2})


def _adopt_domain(swf) -> str:
    """The reusable domain, registered when missing and restored when deprecated (SWF never deletes one)."""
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
        if exc.response["Error"]["Code"] != "DomainAlreadyExistsFault":
            raise
    return _DOMAIN


def _retire_type(swf, domain, wf_type) -> None:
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


def _gone(call, code):
    def undo():
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
    return undo


def _scoped_user(ctx, policy: dict):
    """An IAM user holding only ``policy``; returns its name and an SWF client signing as it."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-swf-tl-")
    iam.create_user(UserName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_gone(lambda: iam.delete_user(UserName=name), "NoSuchEntity"))
    iam.put_user_policy(UserName=name, PolicyName="swf-scope", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_gone(lambda: iam.delete_user_policy(UserName=name, PolicyName="swf-scope"), "NoSuchEntity"))
    key = iam.create_access_key(UserName=name)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(_gone(lambda: iam.delete_access_key(UserName=name, AccessKeyId=key_id), "NoSuchEntity"))
    client = ctx.client(
        "swf",
        creds={"aws_access_key_id": key_id, "aws_secret_access_key": key["SecretAccessKey"]},
        config=_POLL_CONFIG,
    )
    return name, client


def _once_effective(call):
    """Run a call the new principal is allowed to make, backing off while IAM is still catching up."""
    delay = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _NOT_YET_EFFECTIVE or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _refusal(call):
    """(code, message) of the refused call; raises if the call was accepted."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted when a refusal was expected: {result!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A decider allowed PollForDecisionTask only on one task list (swf:taskList.name) gets that list's
    task, is refused on another list with AccessDeniedException, and the refused poll takes no task.

    Reference: https://docs.aws.amazon.com/amazonswf/latest/developerguide/swf-dev-iam.policies.html
    """
    swf = ctx.client("swf", config=_POLL_CONFIG)
    domain = _adopt_domain(swf)
    wf_type = {"name": ctx.unique_name("sim2real-tlscope-"), "version": _VERSION}
    swf.register_workflow_type(
        domain=domain,
        name=wf_type["name"],
        version=wf_type["version"],
        defaultChildPolicy="TERMINATE",
        defaultTaskStartToCloseTimeout="60",
        defaultExecutionStartToCloseTimeout="600",
    )
    ctx.on_cleanup(lambda: _retire_type(swf, domain, wf_type))

    permitted = ctx.unique_name("sim2real-tl-ok-")
    withheld = ctx.unique_name("sim2real-tl-no-")
    domain_arn = f"arn:aws:swf:{ctx.region}:{ctx.account}:/domain/{domain}"
    user, decider = _scoped_user(ctx, {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "swf:PollForDecisionTask",
            "Resource": domain_arn,
            "Condition": {"StringEquals": {"swf:taskList.name": permitted}},
        }],
    })

    runs = {}
    for task_list in (permitted, withheld):
        workflow_id = ctx.unique_name("sim2real-tlscope-wf-")
        run_id = swf.start_workflow_execution(
            domain=domain, workflowId=workflow_id, workflowType=wf_type, taskList={"name": task_list}
        )["runId"]
        ctx.on_cleanup(lambda w=workflow_id, r=run_id: _end_run(swf, domain, w, r))
        runs[task_list] = workflow_id

    task = _once_effective(lambda: decider.poll_for_decision_task(domain=domain, taskList={"name": permitted}))
    assert task.get("taskToken"), f"the permitted poll returned no task: {task!r}"
    assert task["workflowExecution"]["workflowId"] == runs[permitted], (
        f"the permitted poll delivered {task['workflowExecution']!r}"
    )

    got = _refusal(lambda: decider.poll_for_decision_task(domain=domain, taskList={"name": withheld}))
    assert got == (
        "AccessDeniedException",
        f"User: arn:aws:iam::{ctx.account}:user/{user} is not authorized to perform: "
        f"swf:PollForDecisionTask on resource: {domain_arn} because no identity-based policy "
        "allows the swf:PollForDecisionTask action",
    ), (
        f"poll on the withheld task list answered {got!r}"
    )

    # the withheld list's task is still there for a decider allowed to take it
    kept = swf.poll_for_decision_task(domain=domain, taskList={"name": withheld})
    assert kept.get("taskToken"), f"the withheld task list had no task left: {kept!r}"
    assert kept["workflowExecution"]["workflowId"] == runs[withheld], (
        f"the withheld task list delivered {kept['workflowExecution']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
