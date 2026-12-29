"""deploy-stack-lambda-hook-refuses-a-create-by-its-payload-template-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-stack-lambda-hook-refuses-a-create-by-its-payload-template-rejected"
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



# ---- Check-specific: the screening function, the hook, then run(). ----

# The function reads the stack's template from the hook payload and refuses it when any resource
# is classified restricted in its Metadata; every other template is admitted.
_SCREEN = '''
import json
import urllib.request


def handler(event, context):
    url = (event.get("requestData") or {}).get("payload")
    with urllib.request.urlopen(url, timeout=15) as reply:
        body = json.loads(reply.read().decode("utf-8"))
    resources = json.loads(body.get("template") or "{}").get("Resources", {})
    flagged = sorted(k for k, v in resources.items()
                     if (v.get("Metadata") or {}).get("Classification") == "restricted")
    answer = {"clientRequestToken": event.get("clientRequestToken")}
    if flagged:
        answer.update(hookStatus="FAILED", errorCode="NonCompliant",
                      message="restricted resources: " + ",".join(flagged))
    else:
        answer.update(hookStatus="SUCCESS", message="no restricted resources")
    return answer
'''

_DENIED = ("accessdenied", "access denied", "not authorized", "unable to assume")


def _zip_source(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("screen.py", source)
    return buf.getvalue()


def _classified(classification):
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {
        "Ledger": {"Type": "AWS::CloudFormation::WaitConditionHandle",
                   "Metadata": {"Classification": classification}}}})


def _gate_template(alias, function_arn, role_arn, screened):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Screen": {"Type": "AWS::CloudFormation::LambdaHook", "Properties": {
            "Alias": alias,
            "LambdaFunction": function_arn,
            "ExecutionRole": role_arn,
            "TargetOperations": ["STACK"],
            "TargetFilters": {"Actions": ["CREATE"]},
            "FailureMode": "FAIL",
            "HookStatus": "ENABLED",
            # A hook acts Region-wide; the name filter limits it to this check's own stacks.
            "StackFilters": {"FilteringCriteria": "ALL", "StackNames": {"Include": screened}},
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


def _trusting_role(ctx, iam, name, principal, statement=None):
    """A role ``principal`` may assume, carrying ``statement`` inline when given; removed at cleanup."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statement is not None:
        iam.put_role_policy(RoleName=name, PolicyName="call-screen", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": [statement]}))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="call-screen"),
            "NoSuchEntity"))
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


def _create_screen(ctx, lam, logs, name, role_arn):
    """The screening function; a role Lambda cannot assume yet is retried, bounded."""
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(8):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="screen.handler", Code={"ZipFile": _zip_source(_SCREEN)},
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


def _verdicts(events, stack_name):
    """``(HookType, HookStatus, HookFailureMode, HookInvocationPoint)`` of each settled stack row."""
    return [(e.get("HookType"), e["HookStatus"], e.get("HookFailureMode"),
             e.get("HookInvocationPoint"))
            for e in events if e.get("LogicalResourceId") == stack_name and e.get("HookStatus")
            and e["HookStatus"] != "HOOK_IN_PROGRESS"]


def _hook_reasons(events):
    return [e.get("HookStatusReason") for e in events
            if e.get("HookStatus") and e["HookStatus"] != "HOOK_IN_PROGRESS"]


def _admitted_create(ctx, cf, names, template):
    """Create the admitted stack under the next name until the hook could call the function.

    A name is abandoned only while every hook reason is a denial of the new hook role.
    """
    seen = []
    for i, name in enumerate(names):
        stack_id = create_stack(ctx, cf, name, template)
        status = wait_stack(cf, stack_id)
        if status == "CREATE_COMPLETE":
            return name, stack_id
        events = stack_events(cf, stack_id)
        reasons = _hook_reasons(events)
        seen.append((status, _verdicts(events, name), reasons))
        assert reasons and all(any(m in (r or "").lower() for m in _DENIED) for r in reasons), (
            f"the internal template was refused, and not for role propagation: {seen!r}")
        delete_stack(cf, stack_id)
        time.sleep(10 * 2 ** i)
    raise AssertionError(f"the hook role never became usable: {seen!r}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes",
      "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A FAIL-mode stack Lambda hook refuses a create by the template its payload URL serves: a
    restricted resource rolls the stack back unprovisioned, and the same name then creates once
    the template is compliant.

    Reference: https://docs.aws.amazon.com/cloudformation-cli/latest/hooks-userguide/lambda-hooks-create-lambda-function.html
    """
    cf = ctx.client("cloudformation")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    tag = ctx.unique_name("")
    fn_name = f"sim2real-xsvc-hkscr-fn-{tag}"
    fn_role = _trusting_role(ctx, iam, f"sim2real-xsvc-hkscr-fn-{tag}", "lambda.amazonaws.com")
    partition = fn_role.split(":")[1]
    fn_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    hook_role = _trusting_role(
        ctx, iam, f"sim2real-xsvc-hkscr-hook-{tag}", "hooks.cloudformation.amazonaws.com",
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn})
    made = _create_screen(ctx, lam, logs, fn_name, fn_role)
    assert made == fn_arn, f"CreateFunction answered ARN {made!r}, expected {fn_arn!r}"

    alias = f"Simreal::TemplateScreen::Hook{tag}"
    admitted = [f"sim2real-xsvc-hkscr-ok{i}-{tag}" for i in range(3)]
    screened = f"sim2real-xsvc-hkscr-cls-{tag}"
    gate = create_stack(ctx, cf, f"sim2real-xsvc-hkscr-gate-{tag}",
                        _gate_template(alias, fn_arn, hook_role, admitted + [screened]))
    status = wait_stack(cf, gate)
    assert status == "CREATE_COMPLETE", (
        f"hook stack ended {status!r}: {decisive_rows(stack_events(cf, gate))!r}")

    # Positive control: an internal template passes the screen and provisions its handle.
    ok_name, ok_id = _admitted_create(ctx, cf, admitted, _classified("internal"))
    ok_events = stack_events(cf, ok_id)
    ok_rows = _verdicts(ok_events, ok_name)
    assert ok_rows == [(alias, "HOOK_COMPLETE_SUCCEEDED", "FAIL", "PRE_PROVISION")], (
        f"hook rows of the admitted stack {ok_rows!r}; reasons {_hook_reasons(ok_events)!r}")
    ledger = cf.describe_stack_resources(StackName=ok_id)["StackResources"]
    assert [(r["LogicalResourceId"], r["ResourceStatus"]) for r in ledger] == [
        ("Ledger", "CREATE_COMPLETE")], f"admitted stack resources {ledger!r}"

    # The one change: the handle is classified restricted. The hook refuses before provisioning.
    bad_id = create_stack(ctx, cf, screened, _classified("restricted"))
    status = wait_stack(cf, bad_id)
    bad_events = stack_events(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", (
        f"the restricted create ended {status!r}: {decisive_rows(bad_events)!r}")
    bad_rows = _verdicts(bad_events, screened)
    assert bad_rows == [(alias, "HOOK_COMPLETE_FAILED", "FAIL", "PRE_PROVISION")], (
        f"hook rows of the refused stack {bad_rows!r}; reasons {_hook_reasons(bad_events)!r}")
    # The refusal carries the function's own message, so it came from the payload screen.
    bad_reasons = _hook_reasons(bad_events)
    assert len(bad_reasons) == 1 and "restricted resources: Ledger" in (bad_reasons[0] or "") \
        and not any(m in bad_reasons[0].lower() for m in _DENIED), (
            f"the refused stack's hook reasons {bad_reasons!r}")
    touched = [(e["LogicalResourceId"], e["ResourceStatus"]) for e in bad_events
               if e["LogicalResourceId"] == "Ledger"]
    assert touched == [], f"the refused stack still provisioned its handle: {touched!r}"
    left = cf.describe_stack_resources(StackName=bad_id)["StackResources"]
    assert left == [], f"the refused stack holds resources {left!r}"

    # Restore: the same name, with the handle reclassified, is admitted and provisions it.
    delete_stack(cf, bad_id)
    again_id = create_stack(ctx, cf, screened, _classified("internal"))
    status = wait_stack(cf, again_id)
    again_events = stack_events(cf, again_id)
    assert status == "CREATE_COMPLETE", (
        f"the reclassified create ended {status!r}: {decisive_rows(again_events)!r}")
    again_rows = _verdicts(again_events, screened)
    assert again_rows == [(alias, "HOOK_COMPLETE_SUCCEEDED", "FAIL", "PRE_PROVISION")], (
        f"hook rows of the reclassified stack {again_rows!r}")
    handle = cf.describe_stack_resource(StackName=again_id, LogicalResourceId="Ledger")
    assert handle["StackResourceDetail"]["ResourceStatus"] == "CREATE_COMPLETE", (
        f"the reclassified handle reads {handle['StackResourceDetail']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
