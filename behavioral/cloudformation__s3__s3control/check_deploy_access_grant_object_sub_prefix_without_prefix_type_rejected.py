"""deploy-access-grant-object-sub-prefix-without-prefix-type-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-access-grant-object-sub-prefix-without-prefix-type-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3", "s3control"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget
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
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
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


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_NO_INSTANCE = ("AccessGrantsInstanceNotExistsError", "Access Grants Instance does not exist")


def _template(tag_value, permission, sub_prefix, object_type):
    """Bucket, location role, grantee role, instance, location and one grant over the bucket."""
    grant = {
        "AccessGrantsLocationId": {"Fn::GetAtt": ["Location", "AccessGrantsLocationId"]},
        "Permission": permission,
        "Grantee": {"GranteeType": "IAM", "GranteeIdentifier": {"Fn::GetAtt": ["Reader", "Arn"]}},
        "AccessGrantsLocationConfiguration": {"S3SubPrefix": sub_prefix},
        "Tags": [{"Key": "ledger-grant", "Value": tag_value}],
    }
    if object_type:
        grant["S3PrefixType"] = "Object"
    root = {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Data": {"Type": "AWS::S3::Bucket", "Properties": {}},
            "LocationRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow",
                    "Principal": {"Service": "access-grants.s3.amazonaws.com"},
                    "Action": ["sts:AssumeRole", "sts:SetSourceIdentity"],
                }]},
                "Policies": [{"PolicyName": "read-write-ledgers", "PolicyDocument": {
                    "Version": "2012-10-17", "Statement": [{
                        "Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
                        "Resource": {"Fn::Sub": "${Data.Arn}/*"},
                    }]}}],
            }},
            "Reader": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"AWS": root}, "Action": "sts:AssumeRole",
                }]},
            }},
            "Instance": {"Type": "AWS::S3::AccessGrantsInstance", "Properties": {}},
            "Location": {"Type": "AWS::S3::AccessGrantsLocation", "DependsOn": "Instance",
                         "Properties": {
                             "LocationScope": {"Fn::Sub": "s3://${Data}/"},
                             "IamRoleArn": {"Fn::GetAtt": ["LocationRole", "Arn"]},
                         }},
            "Grant": {"Type": "AWS::S3::AccessGrant", "DependsOn": "Instance",
                      "Properties": grant},
        },
        "Outputs": {
            "GrantRef": {"Value": {"Ref": "Grant"}},
            "GrantArn": {"Value": {"Fn::GetAtt": ["Grant", "AccessGrantArn"]}},
            "GrantScope": {"Value": {"Fn::GetAtt": ["Grant", "GrantScope"]}},
            "BucketName": {"Value": {"Ref": "Data"}},
        },
    })


def _failures(cf, stack_id):
    return [(e["LogicalResourceId"], e["ResourceStatus"], e.get("ResourceStatusReason"))
            for e in stack_events(cf, stack_id) if e["ResourceStatus"].endswith("_FAILED")]


def _grant_ids(s3c, account):
    """Every grant id ListAccessGrants pages through (the operation has no paginator)."""
    ids, token = [], None
    while True:
        page = s3c.list_access_grants(AccountId=account, **({"NextToken": token} if token else {}))
        ids += [g["AccessGrantId"] for g in page.get("AccessGrantsList", [])]
        token = page.get("NextToken")
        if not token:
            return sorted(ids)


def _read_grant(s3c, account, grant_id):
    got = s3c.get_access_grant(AccountId=account, AccessGrantId=grant_id)
    return {k: got.get(k) for k in ("AccessGrantArn", "Permission", "GrantScope")}


def _deploy(ctx, cf, s3c, stack, template):
    """Assert the account has no Access Grants instance, deploy, return (stack id, outputs)."""
    # One instance per account and Region: the stack declares it, so none may exist before.
    expect_error(lambda: s3c.get_access_grants_instance(AccountId=ctx.account), *_NO_INSTANCE)
    stack_id = create_stack(ctx, cf, stack, template, Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=420.0)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}: {_failures(cf, stack_id)!r}"
    return stack_id, stack_outputs(cf, stack_id)


def _undeploy(ctx, cf, s3c, stack_id):
    """Delete the stack and read the Access Grants instance absent again."""
    delete_stack(cf, stack_id)
    until_raises(lambda: s3c.get_access_grants_instance(AccountId=ctx.account))
    expect_error(lambda: s3c.get_access_grants_instance(AccountId=ctx.account), *_NO_INSTANCE)


def _bucket_of(cf, stack_id):
    """The physical name CloudFormation gave the Data bucket, from its stack events."""
    names = {e["PhysicalResourceId"] for e in stack_events(cf, stack_id)
             if e["LogicalResourceId"] == "Data" and e.get("PhysicalResourceId")}
    assert len(names) == 1, f"the Data bucket has physical ids {sorted(names)!r}"
    return names.pop()


@tags(
    "axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control",
    "resource:account-singleton:s3-access-grants-instance",
)
def run(ctx) -> None:
    """An AWS::S3::AccessGrant whose sub-prefix names an object, with no S3PrefixType, is refused and
    the stack rolls back with no instance left; the same grant typed Object deploys on that path.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_control_CreateAccessGrant.html
    """
    cf = ctx.client("cloudformation")
    s3c = ctx.client("s3control")
    account = ctx.account
    object_key = "ledgers/2026-q1.csv"

    expect_error(lambda: s3c.get_access_grants_instance(AccountId=account), *_NO_INSTANCE)
    bad = ctx.unique_name("sim2real-xsvc-agobj-")
    bad_id = create_stack(ctx, cf, bad, _template("v1", "READ", object_key, False),
                          Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, bad_id, timeout_s=420.0)
    assert status == "ROLLBACK_COMPLETE", f"untyped object grant stack ended {status!r}"
    rows = [(lid, st) for (lid, st, _r) in _failures(cf, bad_id)]
    assert rows == [("Grant", "CREATE_FAILED")], f"failed rows {_failures(cf, bad_id)!r}"
    bucket = _bucket_of(cf, bad_id)
    got = handler_reason(_failures(cf, bad_id)[0][2], account, bucket)
    want = (f"S3 Access Grants will treat prefix: s3://<name>/{object_key} as a grant to an "
            "object. Please specify s3 prefix type as object or specify a trailing wildcard "
            "(Service: S3Control, Status Code: 400, Request ID: <id>, Extended Request ID: <id>) "
            "(SDK Attempt Count: <n>)", "GeneralServiceException")
    assert got == want, f"handler reason {got!r}, want {want!r}"
    # The rollback took the instance with it: no grant survives anywhere in the account.
    until_raises(lambda: s3c.get_access_grants_instance(AccountId=account))
    expect_error(lambda: s3c.get_access_grants_instance(AccountId=account), *_NO_INSTANCE)
    delete_stack(cf, bad_id)

    # Control: the identical grant with S3PrefixType Object is accepted on the same object path.
    good = ctx.unique_name("sim2real-xsvc-agobj-")
    stack_id, out = _deploy(ctx, cf, s3c, good, _template("v1", "READ", object_key, True))
    grant = out["GrantRef"]
    listed = until(lambda: _grant_ids(s3c, account), lambda ids: grant in ids)
    assert listed == [grant], f"ListAccessGrants holds {listed!r}; the stack's grant is {grant!r}"
    scope = _read_grant(s3c, account, grant)["GrantScope"]
    want_scope = f"s3://{out['BucketName']}/{object_key}"
    assert scope == want_scope, f"the typed grant's scope is {scope!r}, want {want_scope!r}"

    _undeploy(ctx, cf, s3c, stack_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
