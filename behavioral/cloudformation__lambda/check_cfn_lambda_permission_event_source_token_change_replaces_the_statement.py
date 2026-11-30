"""cfn-lambda-permission-event-source-token-change-replaces-the-statement."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-permission-event-source-token-change-replaces-the-statement"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_DONE = frozenset({"CREATE_COMPLETE", "FAILED", "DELETE_COMPLETE", "DELETE_FAILED"})
_STACK_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "REVIEW_IN_PROGRESS",
})


def _settle_change_set(cfn, change_set_id, budget_s=240.0):
    """DescribeChangeSet until the change set stops computing; returns the description."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = cfn.describe_change_set(ChangeSetName=change_set_id)
        if desc["Status"] in _DONE:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {desc['Status']!r} after {budget_s:.0f}s")
        time.sleep(3)


def _settle_stack(cfn, stack_id, budget_s=420.0):
    """DescribeStacks until the stack reaches a settled status; returns that status."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _STACK_SETTLED and status != "REVIEW_IN_PROGRESS":
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(3)


def _remove_stack(cfn, stack_id, budget_s=540.0):
    """Delete the stack by id and wait for DELETE_COMPLETE; any other ending raises."""
    status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("REVIEW_IN_PROGRESS",
                                                          "DELETE_IN_PROGRESS"):
        _settle_stack(cfn, stack_id)
    cfn.delete_stack(StackName=stack_id)
    deadline = time.monotonic() + budget_s
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if stack["StackStatus"] == "DELETE_COMPLETE":
            return
        if stack["StackStatus"] == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack delete ended {stack['StackStatus']!r}: "
                                 f"{stack.get('StackStatusReason')!r}")
        time.sleep(4)


def _open_change_set(ctx, cfn, stack_name, body, kind="CREATE", stack_id=None):
    """CreateChangeSet tagged sim2real=<stack_name>; a CREATE registers its stack's delete at once.

    An UPDATE targets ``stack_id`` and keeps the same tag, so only the template differs.
    """
    out = cfn.create_change_set(
        StackName=stack_id or stack_name, ChangeSetName=ctx.unique_name("sim2real-xsvc-cs-"),
        ChangeSetType=kind, TemplateBody=body, Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": stack_name}])
    if kind == "CREATE":
        ctx.on_cleanup(lambda sid=out["StackId"]: _remove_stack(cfn, sid))
    return out["Id"], out["StackId"]


def _validation_failures(cfn, change_set_id):
    """(logical id, type, validation name, status, failure mode, path) per VALIDATION_ERROR."""
    rows = []
    kw = {"ChangeSetName": change_set_id}
    while True:
        page = cfn.describe_events(**kw)
        rows += [(e.get("LogicalResourceId"), e.get("ResourceType"), e.get("ValidationName"),
                  e.get("ValidationStatus"), e.get("ValidationFailureMode"),
                  e.get("ValidationPath"))
                 for e in page["OperationEvents"] if e.get("EventType") == "VALIDATION_ERROR"]
        if not page.get("NextToken"):
            return sorted(rows)
        kw["NextToken"] = page["NextToken"]


def _error(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, it returned {result!r}")


def _role():
    return {"Type": "AWS::IAM::Role", "Properties": {
        "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}}}


def _function(name, **extra):
    props = {"FunctionName": name, "Runtime": "python3.13", "Handler": "index.handler",
             "Role": {"Fn::GetAtt": ["Exec", "Arn"]},
             "Code": {"ZipFile": "def handler(event, context):\n    return {'n': 7}\n"}}
    props.update(extra)
    return {"Type": "AWS::Lambda::Function", "Properties": props}


def _template(fn_name, account, token):
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {
        "Exec": _role(), "Fn": _function(fn_name),
        "Perm": {"Type": "AWS::Lambda::Permission", "Properties": {
            "FunctionName": {"Ref": "Fn"}, "Action": "lambda:InvokeFunction",
            "Principal": account, "EventSourceToken": token}},
    }})


def _statements(lam, fn_name):
    """(Sid, condition) of every statement in the function's resource policy."""
    policy = json.loads(lam.get_policy(FunctionName=fn_name)["Policy"])
    return sorted((s["Sid"], json.dumps(s.get("Condition"), sort_keys=True))
                  for s in policy["Statement"])


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """EventSourceToken is create-only on AWS::Lambda::Permission: changing it is planned as a
    replacement that requires recreation, and executing it swaps the policy statement for a new
    one carrying only the new token.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    fn_name = ctx.unique_name("sim2real-xsvc-permtok-")
    stack_name = ctx.unique_name("sim2real-xsvc-permtok-st-")
    cs_id, stack_id = _open_change_set(ctx, cfn, stack_name,
                                       _template(fn_name, ctx.account, "token-one"))
    desc = _settle_change_set(cfn, cs_id)
    assert desc["Status"] == "CREATE_COMPLETE", f"initial change set ended {desc['Status']!r}"
    cfn.execute_change_set(ChangeSetName=cs_id)
    status = _settle_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"initial stack ended {status!r}"
    first = _statements(lam, fn_name)
    one = json.dumps({"StringEquals": {"lambda:EventSourceToken": "token-one"}}, sort_keys=True)
    assert [c for _, c in first] == [one], f"initial policy conditions: {first!r}"

    cs_id, _ = _open_change_set(ctx, cfn, stack_name,
                                _template(fn_name, ctx.account, "token-two"),
                                kind="UPDATE", stack_id=stack_id)
    desc = _settle_change_set(cfn, cs_id)
    assert desc["Status"] == "CREATE_COMPLETE", f"update change set ended {desc['Status']!r}"
    plan = {c["ResourceChange"]["LogicalResourceId"]: {
        "action": c["ResourceChange"]["Action"],
        "replacement": c["ResourceChange"].get("Replacement"),
        "details": sorted(
            (d["Target"].get("Attribute") or "", d["Target"].get("Name") or "",
             d["Target"].get("RequiresRecreation") or "", d.get("ChangeSource") or "")
            for d in c["ResourceChange"].get("Details", []))}
        for c in desc["Changes"]}
    detail = ["Properties", "EventSourceToken", "Always", "DirectModification"]
    want = {"Perm": {"action": "Modify", "replacement": "True", "details": [tuple(detail)]}}
    assert plan == want, f"planned changes: expected {want!r}, got {plan!r}"
    still = _statements(lam, fn_name)
    assert still == first, f"a planned change must not touch the policy: {still!r}"

    cfn.execute_change_set(ChangeSetName=cs_id)
    status = _settle_stack(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"token update ended {status!r}"
    after = _statements(lam, fn_name)
    two = json.dumps({"StringEquals": {"lambda:EventSourceToken": "token-two"}}, sort_keys=True)
    assert [c for _, c in after] == [two], f"policy conditions after replacement: {after!r}"
    assert after[0][0] != first[0][0], "replacement must create a new statement id, kept the old"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
