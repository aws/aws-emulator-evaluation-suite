"""deploy-application-inference-profile-reads-back-and-is-gone-after-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-application-inference-profile-reads-back-and-is-gone-after-delete"
GROUP = "deploy"
SERVICES = ["bedrock", "cloudformation"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete deadline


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

_SOURCE_MODEL = "amazon.nova-micro-v1:0"
_GONE = ("ResourceNotFoundException", "Inference profile not found.")
# TagResource words its not-found differently from GetInferenceProfile.
_TAG_GONE = ("ResourceNotFoundException", "Inference Profile not found.")
_DESCRIPTION = "routes deploy check traffic through a copied system profile"


def _system_profile(bedrock):
    """The first, by id, SYSTEM_DEFINED profile here whose id is a geo prefix plus the source model.

    A region may offer several (geo and global); any of them is a valid source to copy from.
    """
    rows = sorted((p for p in paginate(bedrock, "list_inference_profiles",
                                       "inferenceProfileSummaries", typeEquals="SYSTEM_DEFINED")
                   if p["inferenceProfileId"].split(".", 1)[-1] == _SOURCE_MODEL),
                  key=lambda p: p["inferenceProfileId"])
    assert rows, f"no system profile for {_SOURCE_MODEL} in this region"
    return rows[0]


def _template(name, source_arn, tag_value):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Profile": {"Type": "AWS::Bedrock::ApplicationInferenceProfile",
                                  "Properties": {
                                      "InferenceProfileName": name,
                                      "Description": _DESCRIPTION,
                                      "ModelSource": {"CopyFrom": source_arn},
                                      "Tags": [{"Key": "sim2real-cost-centre",
                                                "Value": tag_value}],
                                  }}},
        "Outputs": {
            "ProfileRef": {"Value": {"Ref": "Profile"}},
            "ProfileArn": {"Value": {"Fn::GetAtt": ["Profile", "InferenceProfileArn"]}},
            "ProfileId": {"Value": {"Fn::GetAtt": ["Profile", "InferenceProfileId"]}},
            "ProfileType": {"Value": {"Fn::GetAtt": ["Profile", "Type"]}},
        },
    })


def _own_application_arns(bedrock, name):
    return [p["inferenceProfileArn"] for p in paginate(
        bedrock, "list_inference_profiles", "inferenceProfileSummaries", typeEquals="APPLICATION")
        if p["inferenceProfileName"] == name]


def _tags(bedrock, arn):
    return {t["key"]: t["value"] for t in bedrock.list_tags_for_resource(resourceARN=arn)["tags"]}


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's ApplicationInferenceProfile reads back through Bedrock with its template values.

    Ref, GetAtt, name, description, copied models and tags match; a tag update keeps the same
    profile, and deleting the stack leaves the profile not found and untaggable.
    """
    cf = ctx.client("cloudformation")
    bedrock = ctx.client("bedrock")
    stack = ctx.unique_name("sim2real-cfn-aip-")
    name = ctx.unique_name("sim2real-aip-")

    source = _system_profile(bedrock)
    source_models = sorted(
        m["modelArn"] for m in
        bedrock.get_inference_profile(
            inferenceProfileIdentifier=source["inferenceProfileArn"])["models"])
    assert source_models, f"system profile carries no models: {source!r}"

    stack_id = create_stack(ctx, cf, stack, _template(name, source["inferenceProfileArn"], "alpha"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    arn_prefix = f"arn:{partition}:bedrock:{ctx.region}:{ctx.account}:application-inference-profile/"

    # Ref against an independent, paginated list of application profiles filtered by our name.
    listed = until(lambda: _own_application_arns(bedrock, name), bool)
    assert listed == [out["ProfileRef"]], (
        f"ListInferenceProfiles found {len(listed)} profile(s) named as declared; Ref matches: "
        f"{out['ProfileRef'] in listed!r}"
    )
    arn = listed[0]
    # The stack tag and CloudFormation's own aws:cloudformation:* tags propagate to the profile.
    system_tags = {"sim2real": stack, "aws:cloudformation:stack-name": stack,
                   "aws:cloudformation:logical-id": "Profile",
                   "aws:cloudformation:stack-id": stack_id}
    assert arn == out["ProfileArn"] and arn.startswith(arn_prefix), (
        f"GetAtt InferenceProfileArn equals Ref: {arn == out['ProfileArn']!r}; "
        f"ARN has the application-inference-profile form: {arn.startswith(arn_prefix)!r}"
    )

    got = bedrock.get_inference_profile(inferenceProfileIdentifier=out["ProfileRef"])
    assert got["inferenceProfileArn"] == arn, "GetInferenceProfile answered for another profile"
    assert got["inferenceProfileId"] == out["ProfileId"] == arn.rsplit("/", 1)[1], (
        f"GetAtt InferenceProfileId differs from the service id and the ARN suffix: "
        f"{len(out['ProfileId'])}-char GetAtt vs {len(got['inferenceProfileId'])}-char id"
    )
    fields = {k: got.get(k) for k in ("inferenceProfileName", "description", "type", "status")}
    want = {"inferenceProfileName": name, "description": _DESCRIPTION, "type": "APPLICATION",
            "status": "ACTIVE"}
    assert fields == want, (
        f"profile fields {dict(fields, inferenceProfileName=fields['inferenceProfileName'] == name)!r}"
    )
    assert out["ProfileType"] == "APPLICATION", f"GetAtt Type {out['ProfileType']!r}"
    models = sorted(m["modelArn"] for m in got["models"])
    assert models == source_models, (
        f"copied profile routes to {models!r}, the source system profile to {source_models!r}"
    )
    tag_map = until(lambda: _tags(bedrock, arn),
                    lambda t: t.get("sim2real-cost-centre") == "alpha")
    assert tag_map == {**system_tags, "sim2real-cost-centre": "alpha"}, f"tags {tag_map!r}"

    # A tag-only update is in place: the same profile ARN now carries the new value.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(name, source["inferenceProfileArn"], "bravo"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"tag update ended {status!r}"
    assert stack_outputs(cf, stack_id)["ProfileArn"] == arn, "tag update replaced the profile"
    tag_map = until(lambda: _tags(bedrock, arn),
                    lambda t: t.get("sim2real-cost-centre") == "bravo")
    assert tag_map == {**system_tags, "sim2real-cost-centre": "bravo"}, f"tags {tag_map!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: bedrock.get_inference_profile(inferenceProfileIdentifier=arn))
    expect_error(lambda: bedrock.get_inference_profile(inferenceProfileIdentifier=arn), *_GONE)
    remaining = until(lambda: _own_application_arns(bedrock, name), lambda r: r == [])
    assert remaining == [], f"deleted profile still listed: {len(remaining)} entr(ies)"
    expect_error(
        lambda: bedrock.tag_resource(resourceARN=arn,
                                     tags=[{"key": "sim2real-after", "value": "x"}]),
        *_TAG_GONE,
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
