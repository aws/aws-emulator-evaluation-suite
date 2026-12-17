"""deploy-identity-source-client-id-over-255-characters-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-identity-source-client-id-over-255-characters-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "verifiedpermissions"]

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


def is_subsequence(want, rows):
    """True when ``want`` occurs in ``rows`` in order (gaps allowed)."""
    it = iter(rows)
    return all(w in it for w in want)


# ---- The template, then run(). ----

_TOO_LONG = "c" * 256  # one past the 255-character bound on each Cognito client id


def _template(stem, client_ids):
    """A user pool with two app clients, a policy store and an identity source naming client_ids."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Pool": {"Type": "AWS::Cognito::UserPool", "Properties": {
                "UserPoolName": stem, "UserPoolTags": {"sim2real": stem}}},
            "WebClient": {"Type": "AWS::Cognito::UserPoolClient", "Properties": {
                "UserPoolId": {"Ref": "Pool"}, "ClientName": f"{stem}-web"}},
            "MobileClient": {"Type": "AWS::Cognito::UserPoolClient", "Properties": {
                "UserPoolId": {"Ref": "Pool"}, "ClientName": f"{stem}-mobile"}},
            "Store": {"Type": "AWS::VerifiedPermissions::PolicyStore", "Properties": {
                "ValidationSettings": {"Mode": "OFF"}, "Description": stem}},
            "Source": {"Type": "AWS::VerifiedPermissions::IdentitySource", "Properties": {
                "PolicyStoreId": {"Ref": "Store"},
                "PrincipalEntityType": "Corp::User",
                "Configuration": {"CognitoUserPoolConfiguration": {
                    "UserPoolArn": {"Fn::GetAtt": ["Pool", "Arn"]},
                    "ClientIds": client_ids}}}},
        },
        "Outputs": {
            "StoreId": {"Value": {"Ref": "Store"}},
            "SourceId": {"Value": {"Fn::GetAtt": ["Source", "IdentitySourceId"]}},
            "WebClient": {"Value": {"Ref": "WebClient"}},
            "MobileClient": {"Value": {"Ref": "MobileClient"}},
        },
    })


def _client_ids(avp, store_id, source_id):
    got = avp.get_identity_source(policyStoreId=store_id, identitySourceId=source_id)
    return got["configuration"]["cognitoUserPoolConfiguration"]["clientIds"]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack update giving a templated identity source a 256-character client id fails and rolls
    back with the identity source's failure naming the client id's 255-character bound, leaving
    the same identity source with its original client; naming the pool's other app client succeeds.
    """
    cf = ctx.client("cloudformation")
    avp = ctx.client("verifiedpermissions")
    stem = ctx.unique_name("sim2real-xsvc-avpcid-")

    stack_id = create_stack(ctx, cf, stem, _template(stem, [{"Ref": "WebClient"}]))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    store, source = out["StoreId"], out["SourceId"]
    assert re.fullmatch(r"[a-zA-Z0-9-]{1,200}", source), f"IdentitySourceId {source!r}"
    assert out["WebClient"] != out["MobileClient"], "both app clients share one id"
    start = until(lambda: _client_ids(avp, store, source), lambda ids: ids == [out["WebClient"]])
    assert start == [out["WebClient"]], f"identity source starts with {start!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(stem, [_TOO_LONG]))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"over-long client id update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    rows = decisive_rows(stack_events(cf, stack_id), "Source")
    assert is_subsequence([("Source", "CREATE_COMPLETE"), ("Source", "UPDATE_FAILED")], rows), (
        f"Source rows {rows!r} hold no UPDATE_FAILED after its create"
    )
    reasons = [e.get("ResourceStatusReason") or "" for e in stack_events(cf, stack_id)
               if e["LogicalResourceId"] == "Source" and e["ResourceStatus"] == "UPDATE_FAILED"]
    violation = ("#/Configuration/CognitoUserPoolConfiguration/ClientIds/0: "
                 f"expected maxLength: 255, actual: {len(_TOO_LONG)}")
    assert len(reasons) == 1 and violation in reasons[0], (
        f"Source UPDATE_FAILED reasons {reasons!r} do not name the client id length violation"
    )
    assert stack_outputs(cf, stack_id)["SourceId"] == source, "the rollback replaced the source"
    kept = _client_ids(avp, store, source)
    assert kept == [out["WebClient"]], f"after the rollback the client ids read {kept!r}"
    assert _source_ids(avp, store) == [source], "the store lists another identity source"

    status = _update(cf, stack_id, _template(stem, [{"Ref": "MobileClient"}]))
    assert status == "UPDATE_COMPLETE", f"valid client id update ended {status!r}"
    moved = until(lambda: _client_ids(avp, store, source),
                  lambda ids: ids == [out["MobileClient"]])
    assert moved == [out["MobileClient"]], f"after the valid update the client ids read {moved!r}"


def _source_ids(avp, store_id):
    return sorted(s["identitySourceId"] for s in paginate(
        avp, "list_identity_sources", "identitySources", policyStoreId=store_id))


def _update(cf, stack_id, template):
    cf.update_stack(StackName=stack_id, TemplateBody=template)
    return wait_stack(cf, stack_id, timeout_s=600.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
