"""deploy-cloudwatch-space-propagated-stack-tags-count-toward-fifty-tag-limit-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-cloudwatch-space-propagated-stack-tags-count-toward-fifty-tag-limit-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "cloudwatch", "cloudwatchomni"]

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
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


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


# ---- The templates and the reads. ----

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "cloudwatch.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_REFUSED = (
    "1 validation error detected: Value at 'tags' failed to satisfy constraint: Member must have "
    "length less than or equal to 50 (Service: CloudWatchOmni; Operation: CreateSpace; "
    "Status Code: 400; Error Code: ValidationException; Request ID: <id>)",
    "InvalidRequest",
)


def _home_template(role_name, domain_name):
    """The data-access role and the account's CloudWatch domain a Space needs."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Reader": {"Type": "AWS::IAM::Role", "Properties": {
                "RoleName": role_name, "AssumeRolePolicyDocument": _TRUST}},
            "Home": {"Type": "AWS::CloudWatch::Domain", "Properties": {
                "Name": domain_name, "IdentityProviders": ["IAM"]}},
        },
        "Outputs": {
            "DomainId": {"Value": {"Fn::GetAtt": ["Home", "DomainId"]}},
            "RoleArn": {"Value": {"Fn::GetAtt": ["Reader", "Arn"]}},
        },
    })


def _space_template(space_name, domain_id, role_arn, n_tags):
    """One Space carrying ``n_tags`` template tags, label-00 upwards."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Workspace": {"Type": "AWS::CloudWatch::Space", "Properties": {
            "Name": space_name, "DomainId": domain_id, "DataAccessRoleArn": role_arn,
            "Tags": [{"Key": f"label-{i:02d}", "Value": f"v{i}"} for i in range(n_tags)],
        }}},
        "Outputs": {"SpaceId": {"Value": {"Fn::GetAtt": ["Workspace", "SpaceId"]}},
                    "SpaceRef": {"Value": {"Ref": "Workspace"}}},
    })


def _all_tags(cw, arn):
    """Every tag CloudWatch lists on ``arn``, the aws:-reserved keys included."""
    listed = cw.list_tags_for_resource(ResourceARN=arn)["Tags"]
    return {t["Key"]: t["Value"] for t in listed}


def _spaces_in(cwo, domain_id):
    """{spaceId: name} of every space ListSpaces reports in the domain."""
    return {s["spaceId"]: s["name"]
            for s in paginate(cwo, "list_spaces", "items", domainId=domain_id)}


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control",
      "resource:account-singleton:cloudwatch-domain")
def run(ctx) -> None:
    """The tags a stack adds count toward a Space's 50-tag limit: 47 template tags are refused by
    CreateSpace and leave the domain without a space, while 46 deploy and CloudWatch lists all 50.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cloudwatch-space.html
    """
    cf = ctx.client("cloudformation")
    cw = ctx.client("cloudwatch")
    cwo = ctx.client("cloudwatchomni")

    home_id = create_stack(
        ctx, cf, ctx.unique_name("sim2real-cfnspctag-home-"),
        _home_template(ctx.unique_name("sim2real-cfnspctag-reader-"),
                       ctx.unique_name("sim2real-cfnspctag-dom-")),
        Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, home_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"domain stack ended {status!r}: {decisive_rows(stack_events(cf, home_id))!r}"
    )
    home = stack_outputs(cf, home_id)

    bad_space = ctx.unique_name("sim2real-cfnspctag-bad-")
    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnspctag-badstk-"),
                          _space_template(bad_space, home["DomainId"], home["RoleArn"], 47))
    status = wait_stack(cf, bad_id, timeout_s=600.0)
    events = stack_events(cf, bad_id)
    rows = validation_rows(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"over-limit stack ended {status!r}: {decisive_rows(events)!r}"
    assert rows == [], f"refused by early validation, not by the Space handler: {rows!r}"
    got = handler_reason(failed_reason(events, "Workspace"), ctx.account, bad_space)
    assert got == _REFUSED, f"handler reason {got!r}, expected {_REFUSED!r}"
    # CreateSpace itself was refused, so the domain never held the space for a read to race.
    spaces = _spaces_in(cwo, home["DomainId"])
    assert spaces == {}, f"the refused Space's domain lists {spaces!r}"

    # Control: one template tag fewer puts the space at exactly 50 with the four tags the stack adds.
    good_space = ctx.unique_name("sim2real-cfnspctag-good-")
    good_stack = ctx.unique_name("sim2real-cfnspctag-goodstk-")
    good_id = create_stack(ctx, cf, good_stack,
                           _space_template(good_space, home["DomainId"], home["RoleArn"], 46))
    status = wait_stack(cf, good_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"at-limit stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    good = stack_outputs(cf, good_id)
    spaces = until(lambda: _spaces_in(cwo, home["DomainId"]), lambda m: good["SpaceId"] in m)
    assert spaces == {good["SpaceId"]: good_space}, f"the control's domain lists {spaces!r}"
    want = {f"label-{i:02d}": f"v{i}" for i in range(46)} | {
        "sim2real": good_stack,
        "aws:cloudformation:stack-name": good_stack,
        "aws:cloudformation:stack-id": good_id,
        "aws:cloudformation:logical-id": "Workspace",
    }
    listed = until(lambda: _all_tags(cw, good["SpaceRef"]), lambda t: len(t) >= len(want))
    assert listed == want, (
        f"CloudWatch lists {len(listed)} tag(s) on the control space, expected {len(want)}: "
        f"missing {sorted(set(want) - set(listed))!r}, extra {sorted(set(listed) - set(want))!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
