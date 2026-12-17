"""deploy-b2bi-transformer-template-created-at-ignored-for-service-timestamp."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-b2bi-transformer-template-created-at-ignored-for-service-timestamp"
GROUP = "deploy"
SERVICES = ["b2bi", "cloudformation"]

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












def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")




# ---- Check-specific: the template, then run(). ----

_SUPPLIED_CREATED_AT = "2020-01-01T00:00:00.000Z"


def _transformer_template(name):
    """One inactive inbound X12 820 transformer whose template also supplies a CreatedAt."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Transformer": {"Type": "AWS::B2BI::Transformer", "Properties": {
            "Name": name,
            "Status": "inactive",
            "CreatedAt": _SUPPLIED_CREATED_AT,
            "InputConversion": {
                "FromFormat": "X12",
                "FormatOptions": {"X12": {"TransactionSet": "X12_820", "Version": "VERSION_4030"}},
            },
            "Mapping": {"TemplateLanguage": "JSONATA", "Template": "$.functionalGroups"},
            "Tags": [{"Key": "sim2real-transformer", "Value": name}],
        }}},
        "Outputs": {
            "TransformerId": {"Value": {"Ref": "Transformer"}},
            "CreatedAt": {"Value": {"Fn::GetAtt": ["Transformer", "CreatedAt"]}},
        },
    })


def _iso(text):
    """An ISO 8601 instant as an aware datetime; a trailing Z reads as UTC."""
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CreatedAt written into an AWS::B2BI::Transformer template is ignored: b2bi stamps its own.

    GetAtt CreatedAt equals GetTransformer's createdAt, set while the stack was creating.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-b2bi-transformer.html
    """
    cf = ctx.client("cloudformation")
    b2bi = ctx.client("b2bi")
    name = ctx.unique_name("sim2real-xsvc-b2bi-tcat-")

    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-cfn-b2bi-tcat-"),
                            _transformer_template(name))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    transformer_id = out["TransformerId"]
    assert re.fullmatch(r"tr-[0-9a-f]{17}", transformer_id), (
        f"Ref {transformer_id!r} is not a transformer id"
    )

    listed = [t["transformerId"]
              for t in paginate(b2bi, "list_transformers", "transformers") if t["name"] == name]
    assert listed == [transformer_id], f"ListTransformers by name found {listed!r}"
    got = b2bi.get_transformer(transformerId=transformer_id)
    service_created = got["createdAt"]
    assert (got["name"], got["status"]) == (name, "inactive"), (
        f"GetTransformer reads name {got['name']!r} status {got['status']!r}"
    )

    # The read-only value comes from the service: GetAtt matches GetTransformer, not the template.
    getatt_created = _iso(out["CreatedAt"])
    assert getatt_created == service_created, (
        f"GetAtt CreatedAt {out['CreatedAt']!r} differs from GetTransformer {service_created!r}"
    )
    assert out["CreatedAt"] != _SUPPLIED_CREATED_AT, (
        f"GetAtt CreatedAt echoes the template's {_SUPPLIED_CREATED_AT!r}"
    )
    # Both clocks are AWS's: the stack's CreationTime and the transformer's CREATE_COMPLETE event.
    started = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["CreationTime"]
    done = [e["Timestamp"] for e in stack_events(cf, stack_id)
            if e["LogicalResourceId"] == "Transformer" and e["ResourceStatus"] == "CREATE_COMPLETE"]
    assert len(done) == 1, f"expected one Transformer CREATE_COMPLETE event, got {done!r}"
    assert started <= service_created <= done[0], (
        f"createdAt {service_created!r} lies outside the stack's create, {started!r}..{done[0]!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: b2bi.get_transformer(transformerId=transformer_id))
    refused = _refusal(lambda: b2bi.get_transformer(transformerId=transformer_id))
    want = ("ResourceNotFoundException", f"Transformer not found with ID {transformer_id}")
    assert refused == want, f"expected {want!r}, got {refused!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
