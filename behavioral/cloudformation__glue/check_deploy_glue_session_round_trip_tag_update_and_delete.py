"""deploy-glue-session-round-trip-tag-update-and-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-glue-session-round-trip-tag-update-and-delete"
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


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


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


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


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


# ---- Check-specific: the template, then run(). ----

_IAM_GONE = "NoSuchEntity"


def _refusal(call):
    """``(code, message)`` of the ClientError ``call()`` raises; a success fails, quoting it."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


def _glue_session_role(ctx, iam):
    """A role Glue can assume for the session, with a logs-write-only inline policy."""
    name = ctx.unique_name("sim2real-cfnglue-sess-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": name}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, name))
    writes = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": f"arn:{arn.split(':')[1]}:logs:{ctx.region}:{ctx.account}"
                    ":log-group:/aws-glue/*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="session-logs", PolicyDocument=json.dumps(writes))
    iam.get_waiter("role_exists").wait(RoleName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    return name, arn


def _drop_role(iam, name):
    """Delete the inline policy, then the role; only NoSuchEntity counts as already gone."""
    for undo in (lambda: iam.delete_role_policy(RoleName=name, PolicyName="session-logs"),
                 lambda: iam.delete_role(RoleName=name)):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _IAM_GONE:
                raise


def _session_gone(glue, session_id, timeout_s=300.0):
    """Wait until GetSession no longer answers, so the role outlives the session it runs."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            glue.get_session(Id=session_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "EntityNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"session still answers {timeout_s:.0f}s after its stack delete")
        time.sleep(2)


def _listed_session_ids(glue):
    """Every id ListSessions returns, following NextToken (no paginator exists)."""
    ids, token = [], None
    for _ in range(50):
        page = glue.list_sessions(**({"NextToken": token} if token else {}))
        ids.extend(page.get("Ids", []))
        token = page.get("NextToken")
        if not token:
            return ids
    raise AssertionError("ListSessions still returned a NextToken after 50 pages")


_UNASSUMABLE = "should be given assume role permissions for Glue Service"


def _deploy_once_role_is_usable(ctx, cf, prefix, template, attempts=6):
    """Create the stack, redeploying under a fresh name while Glue cannot yet assume the new role.

    IAM exposes no condition to poll, so the refusal at first use is the signal; returns
    ``(stack name, stack id, final status)``.
    """
    for attempt in range(attempts):
        name = ctx.unique_name(prefix)
        stack_id = create_stack(ctx, cf, name, template)
        status = wait_stack(cf, stack_id, timeout_s=600.0)
        if status == "CREATE_COMPLETE":
            return name, stack_id, status
        reasons = [e.get("ResourceStatusReason") or "" for e in stack_events(cf, stack_id)
                   if e["LogicalResourceId"] == "Session" and e["ResourceStatus"] == "CREATE_FAILED"]
        if attempt + 1 == attempts or not any(_UNASSUMABLE in r for r in reasons):
            return name, stack_id, status
        delete_stack(cf, stack_id)
        time.sleep(min(5 * 2 ** attempt, 30))
    raise AssertionError("unreachable: the loop returns on its last attempt")


def _template(session_id, role_arn, label):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Session": {"Type": "AWS::Glue::Session", "Properties": {
            "Id": session_id,
            "Description": "sim2real interactive session declared by a stack",
            "Role": role_arn,
            "Command": {"Name": "glueetl", "PythonVersion": "3"},
            "GlueVersion": "4.0",
            "WorkerType": "G.1X",
            "NumberOfWorkers": 2,
            "IdleTimeout": 10,
            "DefaultArguments": {"--sim2real-marker": "from-template"},
            "Tags": [{"Key": "sim2real-label", "Value": label}],
        }}},
        "Outputs": {
            "SessionRef": {"Value": {"Ref": "Session"}},
            "SessionArn": {"Value": {"Fn::GetAtt": ["Session", "Arn"]}},
            "SessionStatus": {"Value": {"Fn::GetAtt": ["Session", "Status"]}},
        },
    })


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's Glue session reads back through Glue with every templated property and tag.

    A tag-only update keeps the same session; deleting the stack removes it from GetSession.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-glue-session.html
    """
    cf = ctx.client("cloudformation")
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    session_id = ctx.unique_name("sim2real-cfnglue-sess-id-")

    _, role_arn = _glue_session_role(ctx, iam)
    # Runs after the stack delete (LIFO) and before the role goes.
    ctx.on_cleanup(lambda: _session_gone(glue, session_id))
    stack, stack_id, status = _deploy_once_role_is_usable(
        ctx, cf, "sim2real-cfnglue-sess-", _template(session_id, role_arn, "first"))
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r} "
        f"{[e.get('ResourceStatusReason') for e in stack_events(cf, stack_id)]!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    arn = f"arn:{partition}:glue:{ctx.region}:{ctx.account}:session/{session_id}"

    listed = until(lambda: [i for i in _listed_session_ids(glue) if i == session_id], bool)
    assert listed == [session_id], f"ListSessions holds {listed!r} for the declared id"
    # Ref is the primary identifier (the ARN), whose session part is the listed id.
    assert (out["SessionRef"], out["SessionArn"]) == (arn, arn), (
        f"Ref {out['SessionRef']!r}, GetAtt Arn {out['SessionArn']!r}, expected {arn!r}"
    )
    assert out["SessionRef"].rsplit("/", 1)[1] == listed[0], f"Ref {out['SessionRef']!r}"

    session = glue.get_session(Id=session_id)["Session"]
    got = {k: session.get(k) for k in ("Id", "Description", "Role", "Command", "GlueVersion",
                                        "WorkerType", "NumberOfWorkers", "IdleTimeout")}
    want = {"Id": session_id, "Description": "sim2real interactive session declared by a stack",
            "Role": role_arn, "Command": {"Name": "glueetl", "PythonVersion": "3"},
            "GlueVersion": "4.0", "WorkerType": "G.1X", "NumberOfWorkers": 2, "IdleTimeout": 10}
    assert got == want, f"GetSession reads {got!r}, expected {want!r}"
    args = session.get("DefaultArguments")
    assert args == {"--sim2real-marker": "from-template"}, f"DefaultArguments {args!r}"
    assert out["SessionStatus"] == "READY" and session["Status"] == "READY", (
        f"GetAtt Status {out['SessionStatus']!r}, GetSession Status {session['Status']!r}"
    )
    session_tags = glue.get_tags(ResourceArn=arn)["Tags"]
    assert session_tags == {"sim2real": stack, "sim2real-label": "first"}, (
        f"GetTags {session_tags!r}"
    )

    # Tags update with no interruption: the same session (CreatedOn) carries the new value.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(session_id, role_arn, "second"))
    status = wait_stack(cf, stack_id, timeout_s=300.0)
    assert status == "UPDATE_COMPLETE", f"tag update ended {status!r}"
    retagged = until(lambda: glue.get_tags(ResourceArn=arn)["Tags"],
                     lambda t: t.get("sim2real-label") != "first")
    assert retagged == {"sim2real": stack, "sim2real-label": "second"}, f"GetTags {retagged!r}"
    after = glue.get_session(Id=session_id)["Session"]
    assert after["CreatedOn"] == session["CreatedOn"], (
        f"CreatedOn moved from {session['CreatedOn']!r} to {after['CreatedOn']!r}: replaced"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: glue.get_session(Id=session_id), timeout_s=300.0)
    code, message = _refusal(lambda: glue.get_session(Id=session_id))
    assert code == "EntityNotFoundException" and message.startswith("Session ") and \
        message.endswith(" not found."), (
            f"GetSession on the deleted session answered {(code, message)!r}"
        )
    # A statement needs a live session, so the dead id refuses it.
    run_stmt = _refusal(lambda: glue.run_statement(SessionId=session_id, Code="1 + 1"))
    assert run_stmt == ("EntityNotFoundException", "Entity not found"), (
        f"RunStatement on the deleted session answered {run_stmt!r}"
    )
    gone = until(lambda: [i for i in _listed_session_ids(glue) if i == session_id],
                 lambda r: r == [])
    assert gone == [], f"ListSessions still lists the deleted session: {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
