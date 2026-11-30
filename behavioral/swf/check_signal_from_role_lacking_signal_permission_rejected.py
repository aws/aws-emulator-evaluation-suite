"""signal-from-role-lacking-signal-permission-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "signal-from-role-lacking-signal-permission-rejected"
GROUP = "authorization"
SERVICES = ["swf", "iam", "sts"]

_DOMAIN = "sim2real-swf-shared"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _ensure_domain(swf) -> str:
    """The domain the run's types and executions live in; SWF offers no way to delete a domain."""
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


def _retire_workflow_type(swf, domain: str, wf_type: dict) -> None:
    try:
        swf.deprecate_workflow_type(domain=domain, workflowType=wf_type)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("TypeDeprecatedFault", "UnknownResourceFault"):
            raise
    _teardown(lambda: swf.delete_workflow_type(domain=domain, workflowType=wf_type),
              "UnknownResourceFault")()


def _with_retry(fn, codes, attempts: int = 10):
    """Run ``fn`` until it stops raising one of ``codes`` while new IAM state propagates."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


_FRESH = ("AccessDenied", "AccessDeniedException", "InvalidClientTokenId",
          "UnrecognizedClientException")


def _make_role(ctx, iam, prefix: str, actions: list[str], resource: str) -> str:
    """A role this account may assume whose one inline policy allows ``actions`` on ``resource``."""
    role = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "swf"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": actions, "Resource": resource}]}
    iam.put_role_policy(RoleName=role, PolicyName="swf", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="swf"),
                             "NoSuchEntity"))
    return arn


def _session(ctx, role_arn: str):
    """(swf client, caller ARN) for a fresh session of ``role_arn``."""
    creds = _with_retry(lambda: ctx.client("sts").assume_role(
        RoleArn=role_arn, RoleSessionName=ctx.unique_name("sig-"))["Credentials"], _FRESH)
    keys = {
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    }
    caller = _with_retry(
        lambda: ctx.client("sts", creds=keys).get_caller_identity()["Arn"], _FRESH)
    return ctx.client("swf", creds=keys), caller


def _signals(swf, domain: str, execution: dict) -> list[dict]:
    events = swf.get_workflow_execution_history(domain=domain, execution=execution)["events"]
    return [e["workflowExecutionSignaledEventAttributes"] for e in events
            if e["eventType"] == "WorkflowExecutionSignaled"]


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A role whose policy omits swf:SignalWorkflowExecution is refused with AccessDeniedException
    and records no signal, while a twin role granted the action signals the same run.

    Reference: https://docs.aws.amazon.com/amazonswf/latest/developerguide/swf-dev-iam.policies.html
    """
    swf = ctx.client("swf")
    iam = ctx.client("iam")
    domain = _ensure_domain(swf)
    domain_arn_tail = f":{ctx.account}:/domain/{domain}"
    resource = f"arn:aws:swf:{ctx.region}{domain_arn_tail}"
    reads = ["swf:DescribeWorkflowExecution", "swf:GetWorkflowExecutionHistory"]

    # Twin roles differ only in swf:SignalWorkflowExecution.
    denied_arn = _make_role(ctx, iam, "sim2real-swf-sigperm-deny-", reads, resource)
    granted_arn = _make_role(ctx, iam, "sim2real-swf-sigperm-allow-",
                             reads + ["swf:SignalWorkflowExecution"], resource)

    wf_type = {"name": ctx.unique_name("sim2real-swf-sigperm-"), "version": "v1"}
    swf.register_workflow_type(
        domain=domain, name=wf_type["name"], version=wf_type["version"],
        defaultTaskList={"name": ctx.unique_name("sim2real-swf-sigperm-tl-")},
        defaultExecutionStartToCloseTimeout="900", defaultTaskStartToCloseTimeout="60",
        defaultChildPolicy="TERMINATE",
    )
    ctx.on_cleanup(lambda t=dict(wf_type): _retire_workflow_type(swf, domain, t))

    workflow_id = ctx.unique_name("sim2real-swf-sigperm-wf-")
    run_id = swf.start_workflow_execution(
        domain=domain, workflowId=workflow_id, workflowType=wf_type,
    )["runId"]
    ctx.on_cleanup(_teardown(
        lambda: swf.terminate_workflow_execution(domain=domain, workflowId=workflow_id, runId=run_id),
        "UnknownResourceFault"))
    execution = {"workflowId": workflow_id, "runId": run_id}

    denied, caller = _session(ctx, denied_arn)
    partition = caller.split(":")[1]

    # Positive control: the role's granted read works on the same execution.
    described = _with_retry(
        lambda: denied.describe_workflow_execution(domain=domain, execution=execution), _FRESH)
    status = described["executionInfo"]["executionStatus"]
    assert status == "OPEN", f"the role read executionStatus {status!r}, expected 'OPEN'"

    code, message = _error(lambda: denied.signal_workflow_execution(
        domain=domain, workflowId=workflow_id, runId=run_id, signalName="refused", input="no"))
    expected = (
        f"User: {caller} is not authorized to perform: swf:SignalWorkflowExecution on resource: "
        f"arn:{partition}:swf:{ctx.region}{domain_arn_tail} because no identity-based policy "
        f"allows the swf:SignalWorkflowExecution action"
    )
    assert (code, message) == ("AccessDeniedException", expected), (
        f"signal without permission gave {(code, message)!r}, expected "
        f"{('AccessDeniedException', expected)!r}"
    )
    seen = _signals(swf, domain, execution)
    assert seen == [], f"the refused signal was recorded anyway: {seen!r}"

    granted, _ = _session(ctx, granted_arn)
    _with_retry(lambda: granted.signal_workflow_execution(
        domain=domain, workflowId=workflow_id, runId=run_id, signalName="granted", input="yes"),
        _FRESH)

    seen = [(s["signalName"], s.get("input")) for s in _signals(swf, domain, execution)]
    assert seen == [("granted", "yes")], (
        f"history holds signals {seen!r}, expected only the granted one [('granted', 'yes')]"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
