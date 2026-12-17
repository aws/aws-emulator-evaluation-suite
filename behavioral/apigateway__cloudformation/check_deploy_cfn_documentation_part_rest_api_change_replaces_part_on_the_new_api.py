"""deploy-cfn-documentation-part-rest-api-change-replaces-part-on-the-new-api."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-documentation-part-rest-api-change-replaces-part-on-the-new-api"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation"]

# CloudFormation helpers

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
    """CreateStack with a tag naming the stack; the delete is registered before the call."""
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


def _refusal(fn, undo=None):
    """``(code, message)`` of the ClientError ``fn()`` raises; an unexpected success fails.

    On that success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


# The template and the check


def _template(first_name, second_name, host, summary):
    """Two REST APIs and one API-level documentation part on the API named by ``host``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "First": {"Type": "AWS::ApiGateway::RestApi", "Properties": {"Name": first_name}},
            "Second": {"Type": "AWS::ApiGateway::RestApi", "Properties": {"Name": second_name}},
            "Note": {"Type": "AWS::ApiGateway::DocumentationPart", "Properties": {
                "RestApiId": {"Ref": host},
                "Location": {"Type": "API"},
                "Properties": json.dumps({"description": summary}),
            }},
        },
        "Outputs": {
            "FirstId": {"Value": {"Ref": "First"}},
            "SecondId": {"Value": {"Ref": "Second"}},
            "NoteId": {"Value": {"Ref": "Note"}},
            "NoteAttr": {"Value": {"Fn::GetAtt": ["Note", "DocumentationPartId"]}},
        },
    })


def _parts(agw, api_id):
    """(id, location type, properties) of every documentation part on ``api_id``."""
    return [(p["id"], p["location"]["type"], json.loads(p["properties"]))
            for p in paginate(agw, "get_documentation_parts", "items", restApiId=api_id)]


def _planned(cf, stack_id, template):
    """Create an UPDATE change set for ``template``, wait for it to settle, and return it."""
    cs_id = cf.create_change_set(StackName=stack_id, ChangeSetName="sim2real-move",
                                 ChangeSetType="UPDATE", TemplateBody=template)["Id"]
    cs = until(lambda: cf.describe_change_set(ChangeSetName=cs_id),
               lambda c: c["Status"] in ("CREATE_COMPLETE", "FAILED"))
    assert cs["Status"] == "CREATE_COMPLETE", f"change set ended {cs['Status']!r}"
    return cs


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """RestApiId is create-only on AWS::ApiGateway::DocumentationPart: pointing it at another API
    plans a replacement that builds a new part on that API and deletes the one on the first.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-apigateway-documentationpart.html
    """
    cf = ctx.client("cloudformation")
    agw = ctx.client("apigateway")
    first_name = ctx.unique_name("sim2real-xsvc-docmove-a-")
    second_name = ctx.unique_name("sim2real-xsvc-docmove-b-")
    summary = ctx.unique_name("summary-")

    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-docmove-"),
                            _template(first_name, second_name, "First", summary))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    first, second, before = out["FirstId"], out["SecondId"], out["NoteId"]
    assert out["NoteAttr"] == before, "GetAtt DocumentationPartId differs from Ref"
    on_first = until(lambda: _parts(agw, first), bool)
    assert on_first == [(before, "API", {"description": summary})], (
        f"first API parts {[(p[0] == before, p[1], p[2]) for p in on_first]!r}"
    )
    assert _parts(agw, second) == [], "the second API holds a part before the move"

    moved = _template(first_name, second_name, "Second", summary)
    cs = _planned(cf, stack_id, moved)
    rows = [(c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"],
             c["ResourceChange"].get("Replacement")) for c in cs["Changes"]]
    assert rows == [("Note", "Modify", "True")], f"move planned {rows!r}"
    details = {d["Target"].get("Name"): d["Target"].get("RequiresRecreation")
               for d in cs["Changes"][0]["ResourceChange"]["Details"]
               if d["Target"].get("Attribute") == "Properties"}
    assert details == {"RestApiId": "Always"}, f"move property details {details!r}"
    cf.execute_change_set(ChangeSetName=cs["ChangeSetId"])
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"move ended {status!r}: {decisive_rows(stack_events(cf, stack_id), 'Note')!r}"
    )

    after = stack_outputs(cf, stack_id)["NoteId"]
    assert after != before, "the replaced part kept the first part's id"
    on_second = until(lambda: _parts(agw, second), bool)
    assert on_second == [(after, "API", {"description": summary})], (
        f"second API parts {[(p[0] == after, p[1], p[2]) for p in on_second]!r}"
    )
    left = until(lambda: _parts(agw, first), lambda parts: parts == [])
    assert left == [], f"the first API still holds {len(left)} part(s)"
    got = _refusal(lambda: agw.get_documentation_part(restApiId=first, documentationPartId=before))
    assert got == ("NotFoundException", "Invalid Documentation part identifier specified"), (
        f"GetDocumentationPart on the replaced part answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
