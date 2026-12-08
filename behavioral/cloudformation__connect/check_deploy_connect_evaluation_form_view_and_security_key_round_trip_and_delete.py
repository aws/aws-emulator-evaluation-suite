"""deploy-connect-evaluation-form-view-and-security-key-round-trip-and-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from behavioral_harness import tags

CHECK = "deploy-connect-evaluation-form-view-and-security-key-round-trip-and-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "connect"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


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


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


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

_VIEW_TEMPLATE = {
    "Head": {"Title": "Callback request", "Configuration": {"Layout": {"Columns": ["12"]}}},
    "Body": [{"Type": "Header", "_id": "Callback_Header", "Content": ["Confirm the callback"],
              "Props": {"variant": "h2"}}],
}
_VIEW_ACTIONS = ["Confirm", "Decline"]
_FORM_GONE = ("ResourceNotFoundException", "Resource not found")
_VIEW_GONE = ("ResourceNotFoundException", "View not found")


def _public_pem():
    """A fresh RSA-2048 public key in PEM (SubjectPublicKeyInfo) form, no trailing newline."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode().rstrip("\n")


def _form_items(section_title, question_title):
    return [{"Section": {
        "Title": section_title, "RefId": "greeting", "Instructions": "Score the opening.",
        "Items": [{"Question": {"Title": question_title, "RefId": "named-self",
                                "QuestionType": "TEXT", "Instructions": "Free text."}}],
    }}]


def _template(n, children=True):
    resources = {"Instance": {"Type": "AWS::Connect::Instance", "Properties": {
        "IdentityManagementType": "CONNECT_MANAGED",
        "InstanceAlias": n["alias"],
        "Attributes": {"InboundCalls": False, "OutboundCalls": False},
    }}}
    outputs = {"InstanceArn": {"Value": {"Fn::GetAtt": ["Instance", "Arn"]}}}
    if children:
        instance_arn = {"Fn::GetAtt": ["Instance", "Arn"]}
        resources["Form"] = {"Type": "AWS::Connect::EvaluationForm", "Properties": {
            "InstanceArn": instance_arn,
            "Title": n["form"],
            "Description": "Opening quality review",
            "Status": "ACTIVE",
            "Items": _form_items("Opening", "Did the agent give their name?"),
            "Tags": [{"Key": "review-kind", "Value": n["form"]}],
        }}
        resources["View"] = {"Type": "AWS::Connect::View", "Properties": {
            "InstanceArn": instance_arn,
            "Name": n["view"],
            "Description": "Callback confirmation step",
            "Template": _VIEW_TEMPLATE,
            "Actions": _VIEW_ACTIONS,
            "Tags": [{"Key": "view-kind", "Value": n["view"]}],
        }}
        resources["Key"] = {"Type": "AWS::Connect::SecurityKey", "Properties": {
            "InstanceId": instance_arn,
            "Key": n["pem"],
        }}
        outputs.update({
            "FormRef": {"Value": {"Ref": "Form"}},
            "FormArn": {"Value": {"Fn::GetAtt": ["Form", "EvaluationFormArn"]}},
            "ViewRef": {"Value": {"Ref": "View"}},
            "ViewArn": {"Value": {"Fn::GetAtt": ["View", "ViewArn"]}},
            "ViewId": {"Value": {"Fn::GetAtt": ["View", "ViewId"]}},
            "ViewSha": {"Value": {"Fn::GetAtt": ["View", "ViewContentSha256"]}},
            "KeyRef": {"Value": {"Ref": "Key"}},
            "KeyAssociation": {"Value": {"Fn::GetAtt": ["Key", "AssociationId"]}},
        })
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _shape(value):
    """``value`` with digits as 9 and letters as a, so a mismatch names its form, not the id."""
    return re.sub(r"[A-Za-z]", "a", re.sub(r"[0-9]", "9", value))


def _failures(cfn, stack_id):
    """``(logical id, reason)`` of every failed row, oldest first."""
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
            for e in stack_events(cfn, stack_id) if e["ResourceStatus"].endswith("_FAILED")]


def _user_tags(tag_map):
    """Tags without the aws: prefix CloudFormation reserves for its own."""
    return {k: v for k, v in tag_map.items() if not k.startswith("aws:")}


@tags("axis:happy-path", "cap:c5", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CloudFormation Connect evaluation form, view and security key read back through Connect.

    Refs, GetAtts and properties match Connect's reads; an update dropping the three removes each
    while the instance answers, and the stack delete removes the instance.
    """
    cfn = ctx.client("cloudformation")
    connect = ctx.client("connect")
    n = {
        "alias": ctx.unique_name("sim2real-cfevk-"),
        "form": ctx.unique_name("sim2real-form-"),
        "view": ctx.unique_name("sim2real-view-"),
        "pem": _public_pem(),
    }
    stack = ctx.unique_name("sim2real-cfevk-stk-")
    stack_id = create_stack(ctx, cfn, stack, _template(n))
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}: {_failures(cfn, stack_id)!r}"
    out = stack_outputs(cfn, stack_id)
    instance_arn = out["InstanceArn"]
    assert re.fullmatch(
        rf"arn:aws:connect:{re.escape(ctx.region)}:{ctx.account}:instance/{_UUID}", instance_arn
    ), f"GetAtt Instance.Arn has shape {_shape(instance_arn)!r}"
    instance_id = instance_arn.rsplit("/", 1)[1]
    assert re.fullmatch(_UUID, out["ViewId"]), f"GetAtt ViewId has shape {_shape(out['ViewId'])!r}"
    assert out["ViewArn"] == f"{instance_arn}/view/{out['ViewId']}", (
        f"GetAtt ViewArn has shape {_shape(out['ViewArn'])!r}"
    )
    assert re.fullmatch(_UUID, out["KeyAssociation"]), (
        f"GetAtt AssociationId has shape {_shape(out['KeyAssociation'])!r}"
    )

    # EvaluationForm: the ARN in the paginated list, then DescribeEvaluationForm by its id.
    forms = [f for f in paginate(connect, "list_evaluation_forms", "EvaluationFormSummaryList",
                                 InstanceId=instance_id) if f["Title"] == n["form"]]
    form_arn = out["FormArn"]
    assert [f["EvaluationFormArn"] for f in forms] == [form_arn], (
        f"ListEvaluationForms titled {n['form']!r}: {forms!r}; GetAtt {form_arn!r}"
    )
    assert out["FormRef"] == form_arn, f"Ref Form {out['FormRef']!r} != {form_arn!r}"
    assert form_arn.startswith(f"{instance_arn}/evaluation-form/"), f"form ARN {form_arn!r}"
    form_id = form_arn.rsplit("/", 1)[1]
    form = connect.describe_evaluation_form(
        InstanceId=instance_id, EvaluationFormId=form_id)["EvaluationForm"]
    got = {k: form.get(k) for k in ("EvaluationFormId", "EvaluationFormArn", "Title",
                                    "Description", "Status")}
    want = {"EvaluationFormId": form_id, "EvaluationFormArn": form_arn, "Title": n["form"],
            "Description": "Opening quality review", "Status": "ACTIVE"}
    assert got == want, f"DescribeEvaluationForm {got!r}, expected {want!r}"
    section = form["Items"][0]["Section"]
    question = section["Items"][0]["Question"]
    got = (len(form["Items"]), section["Title"], section["RefId"], section.get("Instructions"),
           len(section["Items"]), question["Title"], question["RefId"],
           question["QuestionType"], question.get("Instructions"))
    want = (1, "Opening", "greeting", "Score the opening.", 1,
            "Did the agent give their name?", "named-self", "TEXT", "Free text.")
    assert got == want, f"form items {form['Items']!r}"
    form_tags = connect.list_tags_for_resource(resourceArn=form_arn).get("tags", {})
    assert _user_tags(form_tags) == {"sim2real": stack, "review-kind": n["form"]}, (
        f"evaluation form tags {form_tags!r}"
    )

    # View: the ARN in the paginated customer-managed list, then DescribeView by its id.
    views = [v for v in paginate(connect, "list_views", "ViewsSummaryList",
                                 InstanceId=instance_id, Type="CUSTOMER_MANAGED")
             if v["Name"] == n["view"]]
    assert [(v["Arn"], v["Id"]) for v in views] == [(out["ViewArn"], out["ViewId"])], (
        f"ListViews named {n['view']!r}: {views!r}; outputs {out!r}"
    )
    assert out["ViewRef"] == out["ViewArn"], f"Ref View {out['ViewRef']!r}"
    view = connect.describe_view(InstanceId=instance_id, ViewId=out["ViewId"])["View"]
    got = {k: view.get(k) for k in ("Id", "Arn", "Name", "Description", "Status", "Type",
                                    "ViewContentSha256")}
    # DescribeView names the version it read: the unqualified ARN plus the $LATEST qualifier.
    want = {"Id": out["ViewId"], "Arn": f"{out['ViewArn']}:$LATEST", "Name": n["view"],
            "Description": "Callback confirmation step", "Status": "PUBLISHED",
            "Type": "CUSTOMER_MANAGED", "ViewContentSha256": out["ViewSha"]}
    assert got == want, f"DescribeView {got!r}, expected {want!r}"
    content = view["Content"]
    got = (json.loads(content["Template"]), sorted(content["Actions"]))
    assert got == (_VIEW_TEMPLATE, sorted(_VIEW_ACTIONS)), f"view content {content!r}"
    assert _user_tags(view.get("Tags", {})) == {"sim2real": stack, "view-kind": n["view"]}, (
        f"view tags {view.get('Tags')!r}"
    )

    # SecurityKey: the association in ListSecurityKeys carries the templated key.
    keys = until(lambda: paginate(connect, "list_security_keys", "SecurityKeys",
                                  InstanceId=instance_id), bool)
    got = [(k["AssociationId"], k["Key"]) for k in keys]
    assert got == [(out["KeyAssociation"], n["pem"])], (
        f"ListSecurityKeys {got!r}; GetAtt AssociationId {out['KeyAssociation']!r}"
    )
    assert out["KeyRef"] == f"{instance_arn}|{out['KeyAssociation']}", (
        f"Ref Key {out['KeyRef']!r}"
    )

    # Children before parent: an update dropping the three leaves the same instance answering.
    instance = connect.describe_instance(InstanceId=instance_id)["Instance"]
    cfn.update_stack(StackName=stack_id, TemplateBody=_template(n, children=False))
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"child-dropping update ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}"
    )
    after = connect.describe_instance(InstanceId=instance_id)["Instance"]
    assert after["CreatedTime"] == instance["CreatedTime"], f"instance after update {after!r}"
    until_raises(lambda: connect.describe_evaluation_form(
        InstanceId=instance_id, EvaluationFormId=form_id))
    expect_error(lambda: connect.describe_evaluation_form(
        InstanceId=instance_id, EvaluationFormId=form_id), *_FORM_GONE)
    until_raises(lambda: connect.describe_view(InstanceId=instance_id, ViewId=out["ViewId"]))
    expect_error(lambda: connect.describe_view(InstanceId=instance_id, ViewId=out["ViewId"]),
                 *_VIEW_GONE)
    left = until(lambda: paginate(connect, "list_security_keys", "SecurityKeys",
                                  InstanceId=instance_id), lambda r: r == [])
    assert left == [], f"security keys after the update {left!r}"

    delete_stack(cfn, stack_id)
    until_raises(lambda: connect.describe_instance(InstanceId=instance_id))
    instance_gone = ("ResourceNotFoundException", f"Instance {instance_id} not found")
    expect_error(lambda: connect.describe_instance(InstanceId=instance_id), *instance_gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
