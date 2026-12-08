"""deploy-wellarchitected-review-template-unknown-lens-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-wellarchitected-review-template-unknown-lens-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "wellarchitected"]

# CloudFormation helpers

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})


_DELETE_BUDGET_S = 600.0  # per stack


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


# ---- Check-specific: the template, then run(). ----

_FRAMEWORK = "wellarchitected"  # the AWS-owned Well-Architected Framework lens alias
_REFUSED = (
    "[Validation] Failed to get lenses <name>. User might be not authorized to access lens. "
    'Response body: {"Reason":""} (Service: WellArchitected; Operation: CreateReviewTemplate; '
    "Status Code: 400; Error Code: ValidationException; Request ID: <id>)",
    "InvalidRequest",
)


def _template(name, lens):
    """A review template whose only lens is ``lens``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Review": {"Type": "AWS::WellArchitected::ReviewTemplate", "Properties": {
            "TemplateName": name,
            "Description": "Lens selection probe",
            "Lenses": [lens],
        }}},
        "Outputs": {"TemplateRef": {"Value": {"Ref": "Review"}}},
    })


def _failures(cf, stack_id):
    """Each FAILED event's logical id and reason, to name why a stack operation ended badly."""
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
            for e in stack_events(cf, stack_id) if e["ResourceStatus"].endswith("_FAILED")]


def _poll(read, settled, timeout_s=90.0):
    """Call ``read()`` every 2 s until ``settled(value)`` holds and return that value.

    A list that never settles within ``timeout_s`` raises, naming the last value read.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"no settled read within {timeout_s:.0f}s: {value!r}")
        time.sleep(2)


def _names(wa, name):
    """Every TemplateArn ListReviewTemplates holds under ``name``, every page."""
    arns, token = [], None
    while True:
        page = wa.list_review_templates(**({"NextToken": token} if token else {}))
        arns += [t["TemplateArn"] for t in page.get("ReviewTemplates", [])
                 if t["TemplateName"] == name]
        token = page.get("NextToken")
        if not token:
            return arns


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A review template naming a lens alias the account does not have fails its create and rolls
    back with no template, while the same template on the framework lens deploys and reads back.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-wellarchitected-reviewtemplate.html
    """
    cf = ctx.client("cloudformation")
    wa = ctx.client("wellarchitected")
    good = ctx.unique_name("sim2real-cfnwa-lens-ok-")
    bad = ctx.unique_name("sim2real-cfnwa-lens-bad-")
    missing_lens = ctx.unique_name("sim2real-nolens-")

    # Positive control: the same template, the one lens a valid alias.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnwa-lens-okstack-"),
                           _template(good, _FRAMEWORK))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {_failures(cf, good_id)!r}"
    )
    arn = stack_outputs(cf, good_id)["TemplateRef"]
    prefix = (f"arn:{good_id.split(':')[1]}:wellarchitected:{ctx.region}:{ctx.account}"
              ":review-template/")
    assert arn.startswith(prefix) and re.fullmatch(r"[0-9a-f]{32}", arn[len(prefix):]), (
        f"control Ref is not a review-template ARN of this account and Region: {len(arn)} chars"
    )
    lenses = wa.get_review_template(TemplateArn=arn)["ReviewTemplate"].get("Lenses")
    assert lenses == [_FRAMEWORK], f"control template lenses {lenses!r}"
    # The same list read that grades the refusal below sees the control template.
    seen = _poll(lambda: _names(wa, good), bool)
    assert seen == [arn], f"ListReviewTemplates holds {len(seen)} row(s) for the control name"

    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnwa-lens-badstack-"),
                          _template(bad, missing_lens))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", (
        f"rejected stack ended {status!r}: {_failures(cf, bad_id)!r}"
    )
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Review")
    got = handler_reason(reason, ctx.account, missing_lens, bad)
    assert got == _REFUSED, f"handler reason {got!r}, expected {_REFUSED!r}"

    # The refused create left no template under the declared name.
    listed = _names(wa, bad)
    assert listed == [], f"the rolled-back template is listed {len(listed)} time(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
