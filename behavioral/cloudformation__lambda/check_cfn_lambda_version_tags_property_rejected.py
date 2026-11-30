"""cfn-lambda-version-tags-property-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-version-tags-property-rejected"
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


def _template(fn_name, version_tags):
    version = {"Type": "AWS::Lambda::Version",
               "Properties": {"FunctionName": {"Ref": "Fn"}, "Description": "first"}}
    if version_tags is not None:
        version["Properties"]["Tags"] = version_tags
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {
        "Exec": _role(), "Fn": _function(fn_name), "Ver": version}})


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AWS::Lambda::Version declares no Tags property, so a Version carrying Tags fails the change
    set's property validation and creates nothing; the same Version without Tags deploys and
    ListVersionsByFunction reads back its published version 1 with the template's description.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    bad_fn = ctx.unique_name("sim2real-xsvc-vertag-")
    tagged = _template(bad_fn, [{"Key": "stage", "Value": "blue"}])
    cs_id, stack_id = _open_change_set(ctx, cfn, ctx.unique_name("sim2real-xsvc-vertag-st-"),
                                       tagged)
    partition = stack_id.split(":")[1]
    desc = _settle_change_set(cfn, cs_id)
    got = (desc["Status"], desc["ExecutionStatus"])
    assert got == ("FAILED", "UNAVAILABLE"), f"tagged Version: change set ended {got!r}"
    failures = _validation_failures(cfn, cs_id)
    want = [("Ver", "AWS::Lambda::Version", "PROPERTY_VALIDATION", "FAILED", "FAIL",
             "/Resources/Ver/Properties/Tags")]
    assert failures == want, f"validation failures: expected {want!r}, got {failures!r}"
    status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    assert status == "REVIEW_IN_PROGRESS", f"refused stack must stay in review, got {status!r}"
    arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{bad_fn}"
    missing = _error(lambda: lam.get_function(FunctionName=bad_fn))
    assert missing == ("ResourceNotFoundException", f"Function not found: {arn}"), (
        f"the refused template's function must not exist: {missing!r}")

    good_fn = ctx.unique_name("sim2real-xsvc-verok-")
    cs_id, stack_id = _open_change_set(ctx, cfn, ctx.unique_name("sim2real-xsvc-verok-st-"),
                                       _template(good_fn, None))
    desc = _settle_change_set(cfn, cs_id)
    got = (desc["Status"], desc["ExecutionStatus"])
    assert got == ("CREATE_COMPLETE", "AVAILABLE"), f"control change set ended {got!r}"
    cfn.execute_change_set(ChangeSetName=cs_id)
    status = _settle_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"control stack ended {status!r}"
    versions = [(v["Version"], v.get("Description"))
                for page in lam.get_paginator("list_versions_by_function").paginate(
                    FunctionName=good_fn) for v in page["Versions"]]
    assert sorted(versions) == [("$LATEST", ""), ("1", "first")], f"versions: {versions!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
