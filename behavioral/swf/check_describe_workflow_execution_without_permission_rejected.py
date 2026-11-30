"""describe-workflow-execution-without-permission-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-workflow-execution-without-permission-rejected"
GROUP = "access-control"
SERVICES = ["swf"]

_DOMAIN = "sim2real-swf-shared"
_SESSION = "sim2real-swf-history-reader"


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A role allowed only GetWorkflowExecutionHistory on the domain reads the run's history but is
    refused DescribeWorkflowExecution with AccessDeniedException; a twin role granted it succeeds.

    Reference: https://docs.aws.amazon.com/amazonswf/latest/apireference/API_DescribeWorkflowExecution.html
    Reference: https://docs.aws.amazon.com/amazonswf/latest/developerguide/swf-dev-iam.html
    """
    swf = ctx.client("swf")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    domain = _adopt_domain(swf)
    domain_arn = f"arn:aws:swf:{ctx.region}:{ctx.account}:/domain/{domain}"

    kind = {"name": ctx.unique_name("sim2real-swf-noperm-type-"), "version": "v1"}
    swf.register_workflow_type(domain=domain, **kind)
    ctx.on_cleanup(lambda: _retire_workflow_type(swf, domain, kind))
    workflow_id = ctx.unique_name("sim2real-swf-noperm-run-")
    run_id = swf.start_workflow_execution(
        domain=domain, workflowId=workflow_id, workflowType=kind,
        taskList={"name": ctx.unique_name("sim2real-swf-noperm-lane-")},
        executionStartToCloseTimeout="600", taskStartToCloseTimeout="120", childPolicy="TERMINATE",
        tagList=["probe-run"],
    )["runId"]
    execution = {"workflowId": workflow_id, "runId": run_id}
    ctx.on_cleanup(_teardown(
        lambda: swf.terminate_workflow_execution(domain=domain, workflowId=workflow_id, runId=run_id),
        "UnknownResourceFault"))

    reader, reader_swf = _role_client(ctx, iam, sts, domain_arn, ["swf:GetWorkflowExecutionHistory"])
    _, twin_swf = _role_client(
        ctx, iam, sts, domain_arn,
        ["swf:GetWorkflowExecutionHistory", "swf:DescribeWorkflowExecution"])

    # Control: the granted read works for the restricted role.
    history = _until_permitted(
        lambda: reader_swf.get_workflow_execution_history(domain=domain, execution=execution))
    first = history["events"][0]
    assert first["eventType"] == "WorkflowExecutionStarted", (
        f"the role's history read began with {first['eventType']!r}")

    # Twin control: a role granted the action too describes the same run.
    described = _until_permitted(
        lambda: twin_swf.describe_workflow_execution(domain=domain, execution=execution))
    info = described["executionInfo"]
    assert info["execution"] == execution, f"twin described {info['execution']!r}, expected {execution!r}"
    assert info["workflowType"] == kind, f"twin described workflow type {info['workflowType']!r}"
    assert info.get("tagList") == ["probe-run"], f"twin described tag list {info.get('tagList')!r}"

    got = _refusal(lambda: reader_swf.describe_workflow_execution(domain=domain, execution=execution))
    expected = (
        "AccessDeniedException",
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{reader}/{_SESSION} is not authorized to "
        f"perform: swf:DescribeWorkflowExecution on resource: {domain_arn} because no "
        "identity-based policy allows the swf:DescribeWorkflowExecution action",
    )
    assert got == expected, f"expected {expected!r}, got {got!r}"

    # The refusal is the role's alone: the run is intact and still open.
    own = swf.describe_workflow_execution(domain=domain, execution=execution)["executionInfo"]
    assert own["executionStatus"] == "OPEN", f"run was {own['executionStatus']!r} after the refusal"


def _role_client(ctx, iam, sts, domain_arn: str, actions: list):
    """A role of this check allowed only ``actions`` on the domain, and an SWF client signed as it."""
    role = ctx.unique_name("sim2real-swf-noperm-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": "swf-noperm"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    _grant(iam, role, domain_arn, actions)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="swf-access"),
                             "NoSuchEntity"))
    creds = _assume(sts, arn)
    client = ctx.client("swf", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    return role, client


def _grant(iam, role: str, domain_arn: str, actions: list) -> None:
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": actions, "Resource": domain_arn}]}
    iam.put_role_policy(RoleName=role, PolicyName="swf-access", PolicyDocument=json.dumps(doc))


def _assume(sts, role_arn: str) -> dict:
    """AssumeRole, retried while the new role's trust policy propagates."""
    for attempt in range(10):
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION,
                                   DurationSeconds=900)["Credentials"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 * 2 ** attempt, 10))
    raise AssertionError("unreachable")


def _until_permitted(call):
    """``call()``, retried while an IAM grant propagates; any other error raises at once."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 * 2 ** attempt, 10))
    raise AssertionError("unreachable")


def _refusal(call) -> tuple:
    """The (code, message) ``call()`` is refused with; a success raises, naming what came back."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _adopt_domain(swf) -> str:
    """Register the long-lived workflow domain, or restore it if deprecated; SWF cannot delete one."""
    try:
        status = swf.describe_domain(name=_DOMAIN)["domainInfo"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise
        status = "ABSENT"
    try:
        if status == "ABSENT":
            swf.register_domain(name=_DOMAIN, workflowExecutionRetentionPeriodInDays="1",
                                tags=[{"key": "sim2real", "value": "swf-domain"}])
        elif status == "DEPRECATED":
            swf.undeprecate_domain(name=_DOMAIN)
    except ClientError as exc:
        # Another run registered or restored it in between.
        if exc.response["Error"]["Code"] != "DomainAlreadyExistsFault":
            raise
    return _DOMAIN


def _retire_workflow_type(swf, domain: str, kind: dict) -> None:
    """Deprecate, then delete, a workflow type this check registered."""
    swf.deprecate_workflow_type(domain=domain, workflowType=kind)
    _teardown(lambda: swf.delete_workflow_type(domain=domain, workflowType=kind),
              "UnknownResourceFault")()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
