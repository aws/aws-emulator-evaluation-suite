"""deploy-access-grant-retag-alone-rejected-as-a-duplicate-grant."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-access-grant-retag-alone-rejected-as-a-duplicate-grant"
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
_GONE_GRANT = ("NoSuchAccessGrantError", "The specified access grant does not exist")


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


def _update(cf, stack_id, template, name):
    """Create an UPDATE change set, execute it and wait: ``(Grant change summary, stack status)``."""
    created = cf.create_change_set(
        StackName=stack_id, ChangeSetName=name, ChangeSetType="UPDATE",
        TemplateBody=template, Capabilities=["CAPABILITY_IAM"],
    )["Id"]
    change_set = until(lambda: cf.describe_change_set(ChangeSetName=created),
                       lambda c: c["Status"] in ("CREATE_COMPLETE", "FAILED"), 120.0)
    assert change_set["Status"] == "CREATE_COMPLETE", (
        f"change set {name} ended {change_set['Status']!r}: {change_set.get('StatusReason')!r}"
    )
    summary = [
        (c["LogicalResourceId"], c["Action"], c.get("Replacement"), sorted(c.get("Scope", [])),
         sorted((d["Target"].get("Name") or d["Target"]["Attribute"],
                 d["Target"].get("RequiresRecreation")) for d in c.get("Details", [])))
        for c in (rc["ResourceChange"] for rc in change_set["Changes"])
    ]
    cf.execute_change_set(ChangeSetName=created)
    return summary, wait_stack(cf, stack_id, timeout_s=420.0)


def _read_grant(s3c, account, grant_id):
    got = s3c.get_access_grant(AccountId=account, AccessGrantId=grant_id)
    return {k: got.get(k) for k in ("AccessGrantArn", "Permission", "GrantScope")}


def _grant_tags(s3c, account, arn):
    tag_list = s3c.list_tags_for_resource(AccountId=account, ResourceArn=arn)["Tags"]
    return sorted((t["Key"], t["Value"]) for t in tag_list)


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


@tags(
    "axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control",
    "resource:account-singleton:s3-access-grants-instance",
)
def run(ctx) -> None:
    """New Tags alone on an AWS::S3::AccessGrant force a replacement that S3 refuses as a duplicate of
    the live grant, so the stack rolls back to it; the same retag with a new Permission replaces it.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-s3-accessgrant.html
    """
    cf = ctx.client("cloudformation")
    s3c = ctx.client("s3control")
    account = ctx.account
    stack = ctx.unique_name("sim2real-xsvc-agtag-")

    stack_id, out = _deploy(ctx, cf, s3c, stack, _template("v1", "READ", "ledgers/*", False))
    partition = stack_id.split(":")[1]
    first = out["GrantRef"]
    listed = until(lambda: _grant_ids(s3c, account), lambda ids: first in ids)
    assert listed == [first], f"ListAccessGrants holds {listed!r}; the stack's grant is {first!r}"
    arn = f"arn:{partition}:s3:{ctx.region}:{account}:access-grants/default/grant/{first}"
    first_tags = _grant_tags(s3c, account, arn)
    want_tags = [("ledger-grant", "v1")]
    assert first_tags == want_tags, f"the created grant carries {first_tags!r}, want {want_tags!r}"

    summary, status = _update(cf, stack_id, _template("v2", "READ", "ledgers/*", False), "retag")
    assert summary == [("Grant", "Modify", "True", ["Properties"], [("Tags", "Always")])], (
        f"the retag change set reads {summary!r}"
    )
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"retag-only update ended {status!r}"
    reasons = [r for (lid, st, r) in _failures(cf, stack_id) if (lid, st) == ("Grant", "UPDATE_FAILED")]
    assert len(reasons) == 1, f"expected one Grant UPDATE_FAILED row, got {_failures(cf, stack_id)!r}"
    got = handler_reason(reasons[0], account, stack)
    want = ("The specified access grant already exists (Service: S3Control, Status Code: 409, "
            "Request ID: <id>, Extended Request ID: <id>) (SDK Attempt Count: <n>)", "AlreadyExists")
    assert got == want, f"handler reason {got!r}, want {want!r}"
    # The rollback leaves the original grant in place: same id, same tags, the only grant listed.
    assert stack_outputs(cf, stack_id)["GrantRef"] == first, "the rolled-back stack names a new grant"
    listed = _grant_ids(s3c, account)
    assert listed == [first], f"after the rollback ListAccessGrants holds {listed!r}, want {[first]!r}"
    kept = _grant_tags(s3c, account, arn)
    assert kept == want_tags, f"after the rollback the grant carries {kept!r}, want {want_tags!r}"

    # Control: the identical retag beside a Permission change is a distinct grant, so it replaces.
    summary, status = _update(cf, stack_id, _template("v2", "READWRITE", "ledgers/*", False),
                              "retagwrite")
    assert status == "UPDATE_COMPLETE", f"retag with READWRITE ended {status!r}: {_failures(cf, stack_id)!r}"
    want_change = [("Grant", "Modify", "True", ["Properties"],
                    [("Permission", "Never"), ("Tags", "Always")])]
    assert summary == want_change, f"change set {summary!r}, want {want_change!r}"
    second = stack_outputs(cf, stack_id)["GrantRef"]
    assert second != first, f"the replaced grant kept the id {first!r}"
    listed = until(lambda: _grant_ids(s3c, account), lambda ids: ids == [second])
    assert listed == [second], f"after the replacement ListAccessGrants holds {listed!r}"
    second_arn = arn.replace(first, second)
    second_tags = _grant_tags(s3c, account, second_arn)
    want_tags = [("ledger-grant", "v2")]
    assert second_tags == want_tags, f"the replacement carries {second_tags!r}, want {want_tags!r}"
    permission = _read_grant(s3c, account, second)["Permission"]
    assert permission == "READWRITE", f"the replacement grant's Permission is {permission!r}"
    expect_error(lambda: s3c.get_access_grant(AccountId=account, AccessGrantId=first),
                 *_GONE_GRANT)

    _undeploy(ctx, cf, s3c, stack_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
