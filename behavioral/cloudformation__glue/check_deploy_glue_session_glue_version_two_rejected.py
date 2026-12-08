"""deploy-glue-session-glue-version-two-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-glue-session-glue-version-two-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "glue"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete deadline
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack carrying a per-run stack tag, which propagates to every taggable resource.

    The cleanup is registered before the call: a stack AWS accepted is deleted even if it raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # OperationEvents carry early-validation results.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def handler_reason(reason):
    """``(message, HandlerErrorCode)`` of a registry-handler failure reason."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return m["message"], m["code"]


# ---- Check-specific: the template, then run(). ----

_IAM_GONE = "NoSuchEntity"
_UNASSUMABLE = "should be given assume role permissions for Glue Service"
# Glue's refusal of a session on Glue version 2.0: its sentence, its error code, the handler code.
_REJECTED = ("Glue version 2.0 is not supported.", "InvalidInputException", "InvalidRequest")
_GLUE_CODE = re.compile(r"Error Code: (?P<code>[A-Za-z]+)[;)]")


def _glue_refusal(message, handler_code):
    """``(leading sentence, Glue error code, HandlerErrorCode)`` of a wrapped Glue refusal."""
    sentence = message.split(" Response body: ", 1)[0]
    found = _GLUE_CODE.search(message)
    return sentence, found["code"] if found else None, handler_code


def _refused_with(call):
    """``(code, message)`` the ClientError of ``call()`` carries; an accepted call fails here."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted where a refusal was expected: {result!r}")


def _session_role(ctx, iam):
    """A role Glue may assume to run sessions; its only grant is writing Glue log streams."""
    name = ctx.unique_name("sim2real-cfnglue-gv-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": name}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _remove_role(iam, name))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": f"arn:{arn.split(':')[1]}:logs:{ctx.region}:{ctx.account}"
                    ":log-group:/aws-glue/*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="glue-log-streams",
                        PolicyDocument=json.dumps(grant))
    iam.get_waiter("role_exists").wait(RoleName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    return arn


def _remove_role(iam, name):
    """Inline policy first, then the role; NoSuchEntity alone means it is already gone."""
    for step in (lambda: iam.delete_role_policy(RoleName=name, PolicyName="glue-log-streams"),
                 lambda: iam.delete_role(RoleName=name)):
        try:
            step()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _IAM_GONE:
                raise


def _await_session_absent(glue, session_id, timeout_s=300.0):
    """Block until GetSession reports the id absent, so its role is removed only afterwards."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            glue.get_session(Id=session_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "EntityNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"session still present {timeout_s:.0f}s after the stack delete")
        time.sleep(2)


def _all_session_ids(glue):
    """The ids of every page of ListSessions; Glue ships no paginator for it."""
    ids, token = [], None
    for _ in range(50):
        page = glue.list_sessions(**({"NextToken": token} if token else {}))
        ids.extend(page.get("Ids", []))
        token = page.get("NextToken")
        if not token:
            return ids
    raise AssertionError("ListSessions kept paging past 50 pages")


def _control_stack(ctx, cf, template, attempts=6):
    """``(stack id, status)`` of the valid twin, redeployed while Glue cannot yet assume the role."""
    for attempt in range(attempts):
        stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnglue-gv-good-"), template)
        status = wait_stack(cf, stack_id, timeout_s=600.0)
        if status == "CREATE_COMPLETE":
            return stack_id, status
        reasons = [e.get("ResourceStatusReason") or "" for e in stack_events(cf, stack_id)
                   if e["LogicalResourceId"] == "Session" and e["ResourceStatus"] == "CREATE_FAILED"]
        if attempt + 1 == attempts or not any(_UNASSUMABLE in r for r in reasons):
            return stack_id, status
        delete_stack(cf, stack_id)
        time.sleep(min(5 * 2 ** attempt, 30))
    raise AssertionError("unreachable: the last attempt returns")


def _template(session_id, role_arn, glue_version):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Session": {"Type": "AWS::Glue::Session", "Properties": {
            "Id": session_id,
            "Role": role_arn,
            "Command": {"Name": "glueetl", "PythonVersion": "3"},
            "GlueVersion": glue_version,
            "WorkerType": "G.1X",
            "NumberOfWorkers": 2,
            "IdleTimeout": 10,
            "Timeout": 30,
        }}},
    })


@tags("axis:rejection", "cap:c2", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack's Glue session on Glue version 2.0 is refused by Glue and rolls back with no session.

    The same template on Glue version 4.0 deploys a session GetSession reads on 4.0.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-glue-session.html
    """
    cf = ctx.client("cloudformation")
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    good_id = ctx.unique_name("sim2real-cfnglue-gv-ok-")
    bad_id = ctx.unique_name("sim2real-cfnglue-gv-v2-")

    role_arn = _session_role(ctx, iam)
    ctx.on_cleanup(lambda: _await_session_absent(glue, good_id))
    ctx.on_cleanup(lambda: _await_session_absent(glue, bad_id))

    # Control: the one property at a legal value; it also proves Glue accepts the role.
    good_stack, status = _control_stack(ctx, cf, _template(good_id, role_arn, "4.0"))
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_stack))!r}"
    )
    control = glue.get_session(Id=good_id)["Session"]
    seen = (control["Id"], control.get("GlueVersion"), control["Status"])
    assert seen == (good_id, "4.0", "READY"), f"control session reads {seen!r}"

    bad_stack = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnglue-gv-bad-"),
                             _template(bad_id, role_arn, "2.0"))
    status = wait_stack(cf, bad_stack, timeout_s=600.0)
    assert status == "ROLLBACK_COMPLETE", f"refused stack ended {status!r}"
    rows = validation_rows(cf, bad_stack)
    assert rows == [], f"refused by early validation, not by Glue: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_stack), "Session")
    got = _glue_refusal(*handler_reason(reason))
    assert got == _REJECTED, f"handler reason {got!r} from {reason!r}, expected {_REJECTED!r}"

    # Glue refused the create, so no session ever existed for these reads to race.
    listed = [i for i in _all_session_ids(glue) if i == bad_id]
    assert listed == [], f"ListSessions lists the refused session: {listed!r}"
    code, message = _refused_with(lambda: glue.get_session(Id=bad_id))
    assert code == "EntityNotFoundException" and message.startswith("Session ") and \
        message.endswith(" not found."), (
            f"GetSession on the refused session answered {(code, message)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
