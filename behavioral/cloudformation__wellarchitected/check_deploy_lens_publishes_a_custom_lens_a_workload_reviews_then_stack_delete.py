"""deploy-lens-publishes-a-custom-lens-a-workload-reviews-then-stack-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lens-publishes-a-custom-lens-a-workload-reviews-then-stack-delete"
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


# ---- Check-specific: the template, then run(). ----

_LENS_DESCRIPTION = "Release readiness questions declared by a deploy check"


def _lens_document(name):
    """A one-pillar, one-question custom lens in the 2021-11-01 lens format."""
    return {
        "schemaVersion": "2021-11-01",
        "name": name,
        "description": _LENS_DESCRIPTION,
        "pillars": [{
            "id": "release_gate",
            "name": "Release gate",
            "questions": [{
                "id": "rollback_plan",
                "title": "Is every release reversible?",
                "description": "A release ships with a tested way back.",
                "choices": [
                    {"id": "rollback_tested", "title": "Rollback is rehearsed",
                     "improvementPlan": {"displayText": "Rehearse a rollback before release."}},
                    {"id": "rollback_no", "title": "None of these"},
                ],
                "riskRules": [
                    {"condition": "rollback_tested", "risk": "NO_RISK"},
                    {"condition": "default", "risk": "HIGH_RISK"},
                ],
            }],
        }],
    }


def _template(lens_name, workload_name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Gate": {"Type": "AWS::WellArchitected::Lens", "Properties": {
                "JSONString": json.dumps(_lens_document(lens_name)),
                "LensVersion": "v1",
                "Tags": [{"Key": "sim2real-lens", "Value": "declared"}],
            }},
            "Reviewed": {"Type": "AWS::WellArchitected::Workload", "Properties": {
                "WorkloadName": workload_name,
                "Description": "Workload reviewed against a declared custom lens",
                "Environment": "PREPRODUCTION",
                "Lenses": [{"Ref": "Gate"}],
                "ReviewOwner": "release-review@example.com",
                "AwsRegions": [{"Ref": "AWS::Region"}],
            }},
        },
        "Outputs": {
            "GateRef": {"Value": {"Ref": "Gate"}},
            "GateArn": {"Value": {"Fn::GetAtt": ["Gate", "LensArn"]}},
            "GateId": {"Value": {"Fn::GetAtt": ["Gate", "LensId"]}},
            "GateName": {"Value": {"Fn::GetAtt": ["Gate", "Name"]}},
            "GateOwner": {"Value": {"Fn::GetAtt": ["Gate", "Owner"]}},
            "ReviewedId": {"Value": {"Fn::GetAtt": ["Reviewed", "WorkloadId"]}},
        },
    })


def _create_failures(cf, stack_id):
    """``(logical id, reason)`` of every CREATE_FAILED row of the stack."""
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
            for e in stack_events(cf, stack_id) if e["ResourceStatus"] == "CREATE_FAILED"]


def _refusal(fn, account):
    """``(code, message with the account masked)`` of the ClientError ``fn()`` raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), masked(err.get("Message", ""), account)
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


def _own_lenses(wa, name):
    """``(arn, status)`` of every self-owned custom lens ListLenses names ``name``, all pages."""
    rows, token = [], None
    while True:
        kw = {"LensType": "CUSTOM_SELF", "LensName": name, "MaxResults": 50}
        if token:
            kw["NextToken"] = token
        page = wa.list_lenses(**kw)
        rows += [(s.get("LensArn"), s.get("LensStatus")) for s in page.get("LensSummaries", [])
                 if s.get("LensName") == name]
        token = page.get("NextToken")
        if not token:
            return rows


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation custom lens is published in Well-Architected and a workload reviews it.

    GetLens, ExportLens and ListLenses match the template, the workload's lens reviews name it,
    and deleting the stack leaves GetLens answering ResourceNotFound for its ARN.
    """
    cf = ctx.client("cloudformation")
    wa = ctx.client("wellarchitected")
    stack = ctx.unique_name("sim2real-cfnwa-lens-")
    lens_name = ctx.unique_name("sim2real-cfnwa-gate-")
    workload_name = ctx.unique_name("sim2real-cfnwa-gated-")

    stack_id = create_stack(ctx, cf, stack, _template(lens_name, workload_name))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {_create_failures(cf, stack_id)!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Gate"
    )["StackResourceDetail"]["PhysicalResourceId"]
    lens_id, reviewed_id = out["GateId"], out["ReviewedId"]
    id_forms = [bool(re.fullmatch(r"[0-9a-f]{32}", v)) for v in (lens_id, reviewed_id)]
    assert id_forms == [True, True], (
        f"GetAtt LensId / WorkloadId are not 32 lowercase hex characters "
        f"(lengths {len(lens_id)}, {len(reviewed_id)})"
    )
    arn = f"arn:{partition}:wellarchitected:{ctx.region}:{ctx.account}:lens/{lens_id}"
    assert (physical, out["GateRef"], out["GateArn"]) == (arn, arn, arn), (
        f"physical id {physical!r}, Ref {out['GateRef']!r}, GetAtt {out['GateArn']!r}, "
        f"expected {arn!r}"
    )
    assert (out["GateName"], out["GateOwner"]) == (lens_name, ctx.account), (
        f"GetAtt Name {out['GateName']!r} / Owner matches the account: "
        f"{out['GateOwner'] == ctx.account!r}"
    )

    listed = until(lambda: _own_lenses(wa, lens_name), bool)
    assert listed == [(arn, "PUBLISHED")], f"ListLenses found {listed!r} for {lens_name!r}"
    lens = wa.get_lens(LensAlias=arn)["Lens"]
    view = {k: lens.get(k) for k in ("LensArn", "LensVersion", "Name", "Description", "Owner")}
    want = {"LensArn": arn, "LensVersion": "v1", "Name": lens_name,
            "Description": _LENS_DESCRIPTION, "Owner": ctx.account}
    assert view == want, f"GetLens read {masked(repr(view), ctx.account)}"
    exported = json.loads(wa.export_lens(LensAlias=arn, LensVersion="v1")["LensJSON"])
    shape = [(p["id"], [(q["id"], [c["id"] for c in q["choices"]]) for q in p["questions"]])
             for p in exported.get("pillars", [])]
    assert (exported.get("name"), shape) == (
        lens_name, [("release_gate", [("rollback_plan", ["rollback_tested", "rollback_no"])])]
    ), f"ExportLens returned name {exported.get('name')!r} and pillars {shape!r}"
    lens_tags = wa.list_tags_for_resource(WorkloadArn=arn).get("Tags", {})
    assert lens_tags == {"sim2real": stack, "sim2real-lens": "declared"}, f"lens tags {lens_tags!r}"

    # The use: the workload the same stack declares carries a lens review of this lens.
    reviews = wa.list_lens_reviews(WorkloadId=reviewed_id).get("LensReviewSummaries", [])
    own = [(r.get("LensArn"), r.get("LensVersion"), r.get("LensStatus"))
           for r in reviews if r.get("LensArn") == arn]
    assert own == [(arn, "v1", "CURRENT")], f"the declared lens's reviews {own!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: wa.get_lens(LensAlias=arn))
    code, message = _refusal(lambda: wa.get_lens(LensAlias=arn), ctx.account)
    # The deleted lens's own id is masked, so only the service's fixed text is compared.
    refused = (code, masked(message, ctx.account, lens_id))
    assert refused == ("ResourceNotFoundException", "[ResourceNotFound] LENS with id "
                       "<name> not found. Lens is not published."), (
        f"GetLens after the stack delete answered {refused!r}"
    )
    gone = until(lambda: _own_lenses(wa, lens_name), lambda rows: rows == [])
    assert gone == [], f"ListLenses still lists {gone!r} after the stack delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
