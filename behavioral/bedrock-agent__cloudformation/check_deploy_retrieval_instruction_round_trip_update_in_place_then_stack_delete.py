"""deploy-retrieval-instruction-round-trip-update-in-place-then-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-retrieval-instruction-round-trip-update-in-place-then-stack-delete"
GROUP = "deploy"
SERVICES = ["bedrock-agent", "cloudformation"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})


_DELETE_BUDGET_S = 600.0  # per stack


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


def expect_error(fn, code, message, undo=None, mask=()):
    """Assert ``fn()`` raises exactly ``(code, message)``, each run value in ``mask`` read as <id>.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message") or ""
        for value in mask:
            text = text.replace(value, "<id>")
        got = (exc.response["Error"].get("Code"), text)
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_SETTLING = ("CREATING", "UPDATING")

_FIRST = {
    "RetrievalGuidance": "Search the warranty handbook before the shipping notes.",
    "Persona": "You are a calm help-desk assistant for an appliance maker.",
    "AnswerFormat": "Give a short answer first, then the steps as a numbered list.",
    "AnswerPolicy": "Answer only from retrieved passages; otherwise say the topic is not covered.",
}
_SECOND = dict(_FIRST, Persona="You are a brief, formal help-desk assistant for an appliance maker.")


def _api_content(fields):
    """The template's Instruction as bedrock-agent's camelCase RetrievalInstructionContent."""
    names = {"RetrievalGuidance": "retrievalGuidance", "Persona": "persona",
             "AnswerFormat": "answerFormat", "AnswerPolicy": "answerPolicy"}
    return {names[k]: v for k, v in fields.items()}


def _template(name, description, fields, tag_value):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Guide": {"Type": "AWS::Bedrock::RetrievalInstruction", "Properties": {
            "Name": name,
            "Description": description,
            "Instruction": fields,
            "Tags": [{"Key": "sim2real-ri", "Value": tag_value}],
        }}},
        "Outputs": {
            "GuideRef": {"Value": {"Ref": "Guide"}},
            "GuideArn": {"Value": {"Fn::GetAtt": ["Guide", "Arn"]}},
            "GuideId": {"Value": {"Fn::GetAtt": ["Guide", "RetrievalInstructionId"]}},
        },
    })


def _settled(ba, rid):
    """GetRetrievalInstruction once its review is no longer in progress."""
    return until(lambda: ba.get_retrieval_instruction(retrievalInstructionId=rid),
                 lambda r: r["lastTransitionStatus"] not in _SETTLING, timeout_s=240.0)


def _own_summaries(ba, name):
    return [s for s in paginate(ba, "list_retrieval_instructions", "retrievalInstructionSummaries")
            if s["name"] == name]


def _user_tags(ba, arn):
    return {k: v for k, v in ba.list_tags_for_resource(resourceArn=arn)["tags"].items()
            if not k.startswith("aws:")}


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation RetrievalInstruction reads back through bedrock-agent with the template's
    name, description, four fields and tags; an in-place update keeps its id, and the stack delete
    removes it.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-bedrock-retrievalinstruction.html
    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/kb-test-agentic-retrieve-instruction.html
    """
    ba = ctx.client("bedrock-agent")
    cf = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-cfnri-rt-")
    name = ctx.unique_name("sim2real-cfnri-rt-g-")

    stack_id = create_stack(ctx, cf, stack, _template(name, "first wording", _FIRST, "one"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    rid = out["GuideId"]
    arn = f"arn:{partition}:bedrock:{ctx.region}:{ctx.account}:retrieval-instruction/{rid}"
    assert (out["GuideRef"], out["GuideArn"]) == (arn, arn), (
        f"Ref {out['GuideRef']!r} and GetAtt Arn {out['GuideArn']!r}, expected {arn!r}"
    )

    # Ref against an independent, paginated list by the declared name.
    listed = until(lambda: _own_summaries(ba, name), bool)
    got_list = [(s["retrievalInstructionId"], s["retrievalInstructionArn"]) for s in listed]
    assert got_list == [(rid, arn)], f"ListRetrievalInstructions for {name!r} gave {got_list!r}"

    first = _settled(ba, rid)
    got = {k: first.get(k) for k in ("retrievalInstructionArn", "name", "description",
                                     "instruction", "status", "lastTransitionStatus")}
    want = {"retrievalInstructionArn": arn, "name": name, "description": "first wording",
            "instruction": _api_content(_FIRST), "status": "ACTIVE",
            "lastTransitionStatus": "CREATE_SUCCESSFUL"}
    assert got == want, f"GetRetrievalInstruction read {got!r}, expected {want!r}"
    tags_now = until(lambda: _user_tags(ba, arn), lambda t: "sim2real-ri" in t)
    assert tags_now == {"sim2real": stack, "sim2real-ri": "one"}, f"tags {tags_now!r}"

    # Description, one field and a tag are update-in-place properties: same id, new content.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(name, "second wording", _SECOND, "two"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    assert stack_outputs(cf, stack_id)["GuideId"] == rid, "the in-place update replaced the id"
    second = _settled(ba, rid)
    got = {k: second.get(k) for k in ("description", "instruction", "status",
                                      "lastTransitionStatus", "createdAt")}
    want = {"description": "second wording", "instruction": _api_content(_SECOND),
            "status": "ACTIVE", "lastTransitionStatus": "UPDATE_SUCCESSFUL",
            "createdAt": first["createdAt"]}
    assert got == want, f"after the update GetRetrievalInstruction read {got!r}, expected {want!r}"
    tags_now = until(lambda: _user_tags(ba, arn), lambda t: t.get("sim2real-ri") == "two")
    assert tags_now == {"sim2real": stack, "sim2real-ri": "two"}, f"tags {tags_now!r}"

    delete_stack(cf, stack_id)
    gone = ("ResourceNotFoundException", "Retrieval instruction <id> was not found in this account.")
    until_raises(lambda: ba.get_retrieval_instruction(retrievalInstructionId=rid))
    expect_error(lambda: ba.get_retrieval_instruction(retrievalInstructionId=rid), *gone,
                 mask=(rid,))
    expect_error(lambda: ba.update_retrieval_instruction(
        retrievalInstructionId=rid, instruction=_api_content(_SECOND)), *gone, mask=(rid,))
    remaining = until(lambda: _own_summaries(ba, name), lambda r: r == [])
    assert remaining == [], f"ListRetrievalInstructions still lists {len(remaining)} for the name"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
