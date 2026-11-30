"""start-workflow-execution-of-unpermitted-type-rejected."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-workflow-execution-of-unpermitted-type-rejected"
GROUP = "authorization"
SERVICES = ["swf"]

_DOMAIN = "sim2real-swf-shared"
_VERSION = "v1"
# answers a fresh access key or inline policy gives before IAM has caught up with it
_PENDING_IAM = ("UnrecognizedClientException", "InvalidClientTokenId", "AccessDeniedException")


def _ensure_domain(swf) -> str:
    """Register the reusable domain if absent, undeprecate it if deprecated; SWF has no domain delete."""
    try:
        status = swf.describe_domain(name=_DOMAIN)["domainInfo"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise
        status = None
    try:
        if status is None:
            swf.register_domain(
                name=_DOMAIN, workflowExecutionRetentionPeriodInDays="1",
                tags=[{"key": "sim2real", "value": CHECK}],
            )
        elif status == "DEPRECATED":
            swf.undeprecate_domain(name=_DOMAIN)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DomainAlreadyExistsFault":
            raise
    return _DOMAIN


def _register(ctx, swf, domain, label) -> dict:
    wf_type = {"name": ctx.unique_name(f"sim2real-{label}-"), "version": _VERSION}
    swf.register_workflow_type(
        domain=domain,
        name=wf_type["name"],
        version=wf_type["version"],
        defaultTaskList={"name": ctx.unique_name("sim2real-typescope-tl-")},
        defaultChildPolicy="TERMINATE",
        defaultTaskStartToCloseTimeout="60",
        defaultExecutionStartToCloseTimeout="600",
    )

    def retire() -> None:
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

    ctx.on_cleanup(retire)
    return wf_type


def _terminator(swf, domain, workflow_id, run_id):
    def stop() -> None:
        try:
            swf.terminate_workflow_execution(domain=domain, workflowId=workflow_id, runId=run_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "UnknownResourceFault":
                raise
    return stop


def _iam_undo(call):
    def undo() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
    return undo


def _starter(ctx, policy: dict):
    """A new IAM user whose only grant is ``policy``; returns its name and an SWF client as that user."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-swf-start-")
    iam.create_user(UserName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_iam_undo(lambda: iam.delete_user(UserName=name)))
    iam.put_user_policy(UserName=name, PolicyName="start-one-type", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_iam_undo(lambda: iam.delete_user_policy(UserName=name, PolicyName="start-one-type")))
    key = iam.create_access_key(UserName=name)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(_iam_undo(lambda: iam.delete_access_key(UserName=name, AccessKeyId=key_id)))
    return name, ctx.client(
        "swf", creds={"aws_access_key_id": key_id, "aws_secret_access_key": key["SecretAccessKey"]}
    )


def _open_with_id(swf, domain, workflow_id) -> list:
    """Open executions carrying ``workflow_id``, every page."""
    oldest = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
    infos, token = [], None
    while True:
        req = {"domain": domain, "startTimeFilter": {"oldestDate": oldest},
               "executionFilter": {"workflowId": workflow_id}}
        if token:
            req["nextPageToken"] = token
        page = swf.list_open_workflow_executions(**req)
        infos.extend(page["executionInfos"])
        token = page.get("nextPageToken")
        if not token:
            return infos


def _listed_open(swf, domain, workflow_id, run_id) -> dict:
    """Poll until the run is listed open; raises when it never is."""
    deadline = time.monotonic() + 60
    while True:
        infos = [i for i in _open_with_id(swf, domain, workflow_id) if i["execution"]["runId"] == run_id]
        if infos:
            return infos[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"run of {workflow_id!r} never appeared among open executions")
        time.sleep(2)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A caller allowed StartWorkflowExecution only for one type (swf:workflowType.name) starts it, is
    refused another type with AccessDeniedException, and the refused start opens no execution.

    Reference: https://docs.aws.amazon.com/amazonswf/latest/developerguide/swf-dev-iam.policies.html
    """
    swf = ctx.client("swf")
    domain = _ensure_domain(swf)
    allowed = _register(ctx, swf, domain, "typeok")
    other = _register(ctx, swf, domain, "typeno")
    domain_arn = f"arn:aws:swf:{ctx.region}:{ctx.account}:/domain/{domain}"
    user, starter = _starter(ctx, {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "swf:StartWorkflowExecution",
            "Resource": domain_arn,
            "Condition": {"StringEquals": {"swf:workflowType.name": allowed["name"]}},
        }],
    })

    ok_id = ctx.unique_name("sim2real-typescope-ok-")
    delay = 1.0
    for attempt in range(10):
        try:
            ok_run = starter.start_workflow_execution(domain=domain, workflowId=ok_id, workflowType=allowed)["runId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _PENDING_IAM or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    ctx.on_cleanup(_terminator(swf, domain, ok_id, ok_run))
    listed = _listed_open(swf, domain, ok_id, ok_run)
    assert listed["workflowType"] == allowed, f"permitted start listed as type {listed['workflowType']!r}"

    denied_id = ctx.unique_name("sim2real-typescope-no-")
    try:
        leaked = starter.start_workflow_execution(domain=domain, workflowId=denied_id, workflowType=other)["runId"]
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(_terminator(swf, domain, denied_id, leaked))
        raise AssertionError("a start of a type outside swf:workflowType.name was accepted")
    assert got == (
        "AccessDeniedException",
        f"User: arn:aws:iam::{ctx.account}:user/{user} is not authorized to perform: "
        f"swf:StartWorkflowExecution on resource: {domain_arn} because no identity-based policy "
        "allows the swf:StartWorkflowExecution action",
    ), f"start of the withheld type answered {got!r}"
    assert _open_with_id(swf, domain, denied_id) == [], "the refused start left an open execution"

    # the same id and type start for a caller allowed every type, so the refusal was the policy's
    admin_run = swf.start_workflow_execution(domain=domain, workflowId=denied_id, workflowType=other)["runId"]
    ctx.on_cleanup(_terminator(swf, domain, denied_id, admin_run))
    relisted = _listed_open(swf, domain, denied_id, admin_run)
    assert relisted["workflowType"] == other, f"unrestricted start listed as type {relisted['workflowType']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
