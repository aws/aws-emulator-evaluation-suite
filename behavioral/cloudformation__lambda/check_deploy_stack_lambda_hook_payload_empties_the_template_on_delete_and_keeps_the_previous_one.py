"""deploy-stack-lambda-hook-payload-empties-the-template-on-delete-and-keeps-the-previous-one."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-stack-lambda-hook-payload-empties-the-template-on-delete-and-keeps-the-previous-one"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack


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
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    The cleanup is registered before the call: a stack AWS accepted is deleted even if the call
    raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    shape = (rf"arn:aws[a-z-]*:cloudformation:{re.escape(ctx.region)}:{ctx.account}"
             rf":stack/{re.escape(name)}/[0-9a-f-]{{36}}")
    assert re.fullmatch(shape, created["StackId"]), (
        f"CreateStack answered StackId {created['StackId']!r} for stack {name!r}")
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


# ---- Check-specific: the inspecting function, the hook, then run(). ----

# For each invocation point, the sorted logical ids the function requires in the payload's
# template and previousTemplate; None stands for an empty value. Any other payload is NonCompliant.
_EXPECTED = {
    "CREATE_PRE_PROVISION": [["Alpha"], None],
    "UPDATE_PRE_PROVISION": [["Alpha", "Beta"], ["Alpha"]],
    # On delete the template is empty while previousTemplate still holds the deployed one.
    "DELETE_PRE_PROVISION": [None, ["Alpha", "Beta"]],
}

_INSPECTOR = '''
import json
import urllib.request

EXPECTED = json.loads(%r)


def _logical_ids(text):
    if not text:
        return None
    return sorted(json.loads(text).get("Resources", {}))


def handler(event, context):
    point = event.get("actionInvocationPoint")
    url = (event.get("requestData") or {}).get("payload")
    with urllib.request.urlopen(url, timeout=15) as reply:
        body = json.loads(reply.read().decode("utf-8"))
    seen = [_logical_ids(body.get("template")), _logical_ids(body.get("previousTemplate"))]
    answer = {"clientRequestToken": event.get("clientRequestToken"),
              "message": json.dumps({"point": point, "seen": seen})}
    if EXPECTED.get(point) == seen:
        answer["hookStatus"] = "SUCCESS"
    else:
        answer.update(hookStatus="FAILED", errorCode="NonCompliant")
    return answer
''' % json.dumps(_EXPECTED)

_DENIED = ("accessdenied", "access denied", "not authorized", "unable to assume")


def _zip_source(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("inspect.py", source)
    return buf.getvalue()


def _handles(*logical_ids):
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {
        i: {"Type": "AWS::CloudFormation::WaitConditionHandle"} for i in logical_ids}})


def _hook_stack_template(alias, function_arn, role_arn, watched):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Inspector": {"Type": "AWS::CloudFormation::LambdaHook", "Properties": {
            "Alias": alias,
            "LambdaFunction": function_arn,
            "ExecutionRole": role_arn,
            "TargetOperations": ["STACK"],
            "TargetFilters": {"Actions": ["CREATE", "UPDATE", "DELETE"]},
            # WARN: a NonCompliant verdict is recorded on the stack but never blocks it.
            "FailureMode": "WARN",
            "HookStatus": "ENABLED",
            # A hook acts Region-wide; the name filter limits it to this check's own stacks.
            "StackFilters": {"FilteringCriteria": "ALL", "StackNames": {"Include": watched}},
        }}},
    })


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _service_role(ctx, iam, name, principal, statement=None):
    """A role ``principal`` may assume, with one inline statement when given; removed at cleanup."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole answered ARN {arn!r} for role {name!r}")
    if statement is not None:
        iam.put_role_policy(RoleName=name, PolicyName="invoke", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": [statement]}))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke"), "NoSuchEntity"))
    return arn


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=180.0):
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads")
            time.sleep(interval_s)


def _create_inspector(ctx, lam, logs, name, role_arn):
    """The inspecting function; a role Lambda cannot assume yet is retried, bounded."""
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(8):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="inspect.handler", Code={"ZipFile": _zip_source(_INSPECTOR)},
                Timeout=20, Tags={"sim2real": name})["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _hook_rows(events, stack_name):
    """``(HookType, HookStatus, HookFailureMode, HookInvocationPoint)`` of each settled stack row."""
    return [(e.get("HookType"), e["HookStatus"], e.get("HookFailureMode"),
             e.get("HookInvocationPoint"))
            for e in events if e.get("LogicalResourceId") == stack_name and e.get("HookStatus")
            and e["HookStatus"] != "HOOK_IN_PROGRESS"]


def _reasons(events):
    return [e.get("HookStatusReason") for e in events
            if e.get("HookStatus") and e["HookStatus"] != "HOOK_IN_PROGRESS"]


def _first_inspected_create(ctx, cf, names, template):
    """Create the watched stack under the next name until its create hook ran the function.

    A name is abandoned only while every hook reason is a denial of the new hook role.
    """
    seen = []
    for i, name in enumerate(names):
        stack_id = create_stack(ctx, cf, name, template)
        status = wait_stack(cf, stack_id)
        events = stack_events(cf, stack_id)
        rows = _hook_rows(events, name)
        if rows and all(r[1] == "HOOK_COMPLETE_SUCCEEDED" for r in rows):
            return name, stack_id, status
        reasons = _reasons(events)
        seen.append((status, rows, reasons))
        assert reasons and all(any(m in (r or "").lower() for m in _DENIED) for r in reasons), (
            f"the create hook did not pass the payload check: {seen!r}")
        delete_stack(cf, stack_id)
        time.sleep(10 * 2 ** i)
    raise AssertionError(f"the hook role never became usable: {seen!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:data-plane", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A stack Lambda hook's presigned payload holds the new template on create, the new and the
    previous template on update, and on delete an empty template beside the deployed one.

    Reference: https://docs.aws.amazon.com/cloudformation-cli/latest/hooks-userguide/lambda-hooks-create-lambda-function.html
    """
    cf = ctx.client("cloudformation")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    tag = ctx.unique_name("")
    fn_name = f"sim2real-xsvc-hkpl-fn-{tag}"
    fn_role = _service_role(ctx, iam, f"sim2real-xsvc-hkpl-fn-{tag}", "lambda.amazonaws.com")
    partition = fn_role.split(":")[1]
    fn_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    hook_role = _service_role(
        ctx, iam, f"sim2real-xsvc-hkpl-hook-{tag}", "hooks.cloudformation.amazonaws.com",
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn})
    created_arn = _create_inspector(ctx, lam, logs, fn_name, fn_role)
    assert created_arn == fn_arn, f"CreateFunction answered ARN {created_arn!r}, expected {fn_arn!r}"

    alias = f"Simreal::PayloadView::Hook{tag}"
    watched = [f"sim2real-xsvc-hkpl-w{i}-{tag}" for i in range(3)]
    odd = f"sim2real-xsvc-hkpl-odd-{tag}"
    hook_stack = create_stack(ctx, cf, f"sim2real-xsvc-hkpl-hook-{tag}",
                              _hook_stack_template(alias, fn_arn, hook_role, watched + [odd]))
    status = wait_stack(cf, hook_stack)
    assert status == "CREATE_COMPLETE", (
        f"hook stack ended {status!r}: {decisive_rows(stack_events(cf, hook_stack))!r}")

    # Create: the payload's template names Alpha and its previousTemplate is empty.
    name, stack_id, status = _first_inspected_create(ctx, cf, watched, _handles("Alpha"))
    assert status == "CREATE_COMPLETE", f"watched stack create ended {status!r}"

    # Update: the template names Alpha and Beta, the previousTemplate the deployed Alpha.
    cf.update_stack(StackName=stack_id, TemplateBody=_handles("Alpha", "Beta"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"watched stack update ended {status!r}"
    beta = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Beta")
    assert beta["StackResourceDetail"]["ResourceStatus"] == "CREATE_COMPLETE", (
        f"the update's Beta handle reads {beta['StackResourceDetail']!r}")

    # Delete: the template is empty, the previousTemplate the deployed one; the stack is gone.
    delete_stack(cf, stack_id)
    try:
        gone = cf.describe_stacks(StackName=name)
    except ClientError as exc:
        gone = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
    assert gone == ("ValidationError", f"Stack with id {name} does not exist"), (
        f"DescribeStacks by the deleted name answered {gone!r}")
    events = stack_events(cf, stack_id)
    rows = _hook_rows(events, name)
    want = [(alias, "HOOK_COMPLETE_SUCCEEDED", "WARN", "PRE_PROVISION")] * 3
    assert rows == want, (
        f"hook rows over create, update and delete {rows!r}, expected {want!r}; "
        f"reasons {_reasons(events)!r}")

    # Control: a create whose template names Gamma fails the function's payload check, so its
    # verdict reaches the stack as a WARN failure while the stack still creates.
    odd_id = create_stack(ctx, cf, odd, _handles("Gamma"))
    status = wait_stack(cf, odd_id)
    odd_events = stack_events(cf, odd_id)
    assert status == "CREATE_COMPLETE", (
        f"a WARN-mode NonCompliant create ended {status!r}: {decisive_rows(odd_events)!r}")
    odd_rows = _hook_rows(odd_events, odd)
    assert odd_rows == [(alias, "HOOK_COMPLETE_FAILED", "WARN", "PRE_PROVISION")], (
        f"hook rows of the mismatching create {odd_rows!r}; reasons {_reasons(odd_events)!r}")
    gamma = cf.describe_stack_resource(StackName=odd_id, LogicalResourceId="Gamma")
    assert gamma["StackResourceDetail"]["ResourceStatus"] == "CREATE_COMPLETE", (
        f"the warned stack's Gamma handle reads {gamma['StackResourceDetail']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
