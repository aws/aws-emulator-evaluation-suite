"""deploy-lens-risk-rule-with-unknown-risk-level-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-lens-risk-rule-with-unknown-risk-level-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "wellarchitected"]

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

_REJECTED = (
    '[Validation] Invalid risk(allowed values are: "HIGH_RISK", "MEDIUM_RISK", "NO_RISK") in '
    'question=key_rotation in pillar=credential_care Response body: {"Reason":""} '
    "(Service: WellArchitected; Operation: ImportLens; Status Code: 400; "
    "Error Code: ValidationException; Request ID: <id>)",
    "InvalidRequest",
)


def _lens(name, fallback_risk):
    """A one-question custom lens whose default risk rule maps to ``fallback_risk``."""
    rules = [{"condition": "keys_rotated", "risk": "NO_RISK"},
             {"condition": "default", "risk": fallback_risk}]
    return {
        "schemaVersion": "2021-11-01",
        "name": name,
        "description": "Credential hygiene questions",
        "pillars": [{
            "id": "credential_care",
            "name": "Credential care",
            "questions": [{
                "id": "key_rotation",
                "title": "Are long-lived keys rotated?",
                "description": "Access keys are replaced on a schedule.",
                "choices": [
                    {"id": "keys_rotated", "title": "Keys rotate on a schedule",
                     "improvementPlan": {"displayText": "Schedule access key rotation."}},
                    {"id": "keys_no", "title": "None of these"},
                ],
                "riskRules": rules,
            }],
        }],
    }


def _template(name, fallback_risk):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Rules": {"Type": "AWS::WellArchitected::Lens", "Properties": {
            "JSONString": json.dumps(_lens(name, fallback_risk)),
            "LensVersion": "v1",
        }}},
        "Outputs": {"RulesArn": {"Value": {"Ref": "Rules"}}},
    })


def _own_lens_arns(wa, name):
    """ARNs of every self-owned custom lens ListLenses names ``name``, all pages."""
    arns, token = [], None
    while True:
        kw = {"LensType": "CUSTOM_SELF", "LensName": name, "MaxResults": 50}
        if token:
            kw["NextToken"] = token
        page = wa.list_lenses(**kw)
        arns += [s.get("LensArn") for s in page.get("LensSummaries", [])
                 if s.get("LensName") == name]
        token = page.get("NextToken")
        if not token:
            return arns


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation custom lens whose risk rule names LOW_RISK is refused by the import.

    No lens of that name exists, while the same lens mapping the rule to MEDIUM_RISK deploys and
    is published.

    Reference: https://docs.aws.amazon.com/wellarchitected/latest/userguide/lenses-format-specification.html
    """
    cf = ctx.client("cloudformation")
    wa = ctx.client("wellarchitected")
    good_name = ctx.unique_name("sim2real-cfnwa-rules-good-")
    bad_name = ctx.unique_name("sim2real-cfnwa-rules-bad-")

    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnwa-rules-goodstack-"),
                           _template(good_name, "MEDIUM_RISK"))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", f"control stack ended {status!r}"
    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cf.describe_stacks(StackName=good_id)["Stacks"][0].get("Outputs", [])}
    good_arn = outputs["RulesArn"]
    partition = good_id.split(":")[1]
    lens_arn_form = (rf"arn:{re.escape(partition)}:wellarchitected:{re.escape(ctx.region)}:"
                     rf"{ctx.account}:lens/[0-9a-f]{{32}}")
    assert re.fullmatch(lens_arn_form, good_arn), (
        f"Ref of the control lens is not a lens ARN in this account and Region "
        f"(length {len(good_arn)})"
    )
    lens = wa.get_lens(LensAlias=good_arn)["Lens"]
    assert (lens.get("Name"), lens.get("LensVersion")) == (good_name, "v1"), (
        f"control lens reads {lens.get('Name')!r} version {lens.get('LensVersion')!r}"
    )

    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnwa-rules-badstack-"),
                          _template(bad_name, "LOW_RISK"))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"LOW_RISK lens stack ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    got = handler_reason(failed_reason(stack_events(cf, bad_id), "Rules"), ctx.account, bad_name)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"

    # The same listing finds the control lens by its own name, so an empty answer for the
    # refused name is not a listing that finds nothing.
    listed = (_own_lens_arns(wa, good_name), _own_lens_arns(wa, bad_name))
    assert listed == ([good_arn], []), (
        f"ListLenses found {len(listed[0])} control lens(es) (expected exactly the control) and "
        f"{len(listed[1])} for the refused name (expected none)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
