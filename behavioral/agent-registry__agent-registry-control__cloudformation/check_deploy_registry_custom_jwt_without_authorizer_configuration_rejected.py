"""deploy-registry-custom-jwt-without-authorizer-configuration-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-registry-custom-jwt-without-authorizer-configuration-rejected"
GROUP = "deploy"
SERVICES = ["agent-registry", "agent-registry-control", "cloudformation"]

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


def _registry_template(registry_name, authorizer, jwt=None):
    """One registry with ``authorizer``; ``jwt`` = (discovery URL, client id) adds its config."""
    props = {"Name": registry_name, "AuthorizerType": authorizer}
    if jwt is not None:
        props["DiscoveryConfiguration"] = {"AuthorizerConfiguration": {"CustomJWTAuthorizer": {
            "DiscoveryUrl": jwt[0], "AllowedClients": [jwt[1]]}}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Shelf": {"Type": "AWS::AgentRegistry::Registry", "Properties": props}},
        "Outputs": {
            "ShelfArn": {"Value": {"Ref": "Shelf"}},
            "ShelfId": {"Value": {"Fn::GetAtt": ["Shelf", "RegistryId"]}},
        },
    })


def _named(arc, name):
    """registryArn of every registry ListRegistries returns under ``name``."""
    return sorted(r["registryArn"] for r in paginate(arc, "list_registries", "registries")
                  if r["name"] == name)


def _drop_pool(idp, pool_id):
    def undo():
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return undo


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A stack update to CUSTOM_JWT without an authorizer configuration is refused with
    ValidationException and rolls back; the original IAM registry still serves SigV4 search.
    """
    cfn = ctx.client("cloudformation")
    arc = ctx.client("agent-registry-control")
    ar = ctx.client("agent-registry")
    idp = ctx.client("cognito-idp")
    stack = ctx.unique_name("sim2real-xsvc-arnocfg-")
    registry_name = ctx.unique_name("sim2real-xsvc-arnocfg-reg-")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-arnocfg-pool-"),
        UserPoolTags={"sim2real": stack}, DeletionProtection="INACTIVE",
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop_pool(idp, pool_id))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), f"pool id {pool_id!r}"
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-registry-app")["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[a-z0-9]{1,128}", client_id), f"app client id {client_id!r}"
    discovery = (f"https://cognito-idp.{ctx.region}.amazonaws.com/{pool_id}"
                 "/.well-known/openid-configuration")

    stack_id = create_stack(ctx, cfn, stack, _registry_template(registry_name, "AWS_IAM"))
    status = wait_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}")
    first = stack_outputs(cfn, stack_id)
    partition = stack_id.split(":")[1]
    assert first["ShelfArn"] == (f"arn:{partition}:agent-registry:{ctx.region}:{ctx.account}"
                                 f":registry/{first['ShelfId']}"), f"outputs {first!r}"

    cfn.update_stack(StackName=stack_id,
                     TemplateBody=_registry_template(registry_name, "CUSTOM_JWT"))
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"config-less JWT update ended {status!r}"
    rows = validation_rows(cfn, stack_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    got = handler_reason(failed_reason(stack_events(cfn, stack_id), "Shelf", "UPDATE_FAILED"),
                         ctx.account, registry_name)
    want = ("authorizerConfiguration is required when authorizerType is CUSTOM_JWT (Service: "
            "Agent Registry Control; Operation: CreateRegistry; Status Code: 400; Error Code: "
            "ValidationException; Request ID: <id>)", "InvalidRequest")
    assert got == want, f"handler reason {got!r}, expected {want!r}"

    # Nothing was replaced: the same IAM registry is the only one under the name and still serves.
    assert stack_outputs(cfn, stack_id) == first, "stack outputs changed across the rollback"
    kept = arc.get_registry(registryId=first["ShelfId"])
    got = (kept["registryArn"], kept["discoveryConfiguration"])
    assert got == (first["ShelfArn"], {"authorizerType": "AWS_IAM"}), f"registry reads {got!r}"
    named = until(lambda: _named(arc, registry_name), lambda arns: arns == [first["ShelfArn"]])
    assert named == [first["ShelfArn"]], f"ListRegistries under the name: {named!r}"
    found = ar.search_discoverable_registry_records(
        searchQuery="agent", registryIds=[first["ShelfId"]])["registryRecords"]
    assert found == [], f"SigV4 search of the kept IAM registry returned {found!r}"

    # Control: the same change with its authorizer configuration replaces the registry.
    cfn.update_stack(StackName=stack_id, TemplateBody=_registry_template(
        registry_name, "CUSTOM_JWT", (discovery, client_id)))
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"configured JWT update ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}")
    second = stack_outputs(cfn, stack_id)
    assert second["ShelfId"] != first["ShelfId"], "the configured change kept the registry id"
    expect_error(lambda: ar.search_discoverable_registry_records(
        searchQuery="agent", registryIds=[second["ShelfId"]]), "AccessDeniedException",
        "Access denied: the authentication type does not match the registry's authorizer "
        "configuration")

    delete_stack(cfn, stack_id)
    until_raises(lambda: arc.get_registry(registryId=second["ShelfId"]))
    expect_error(lambda: arc.get_registry(registryId=second["ShelfId"]),
                 "ResourceNotFoundException", f"Registry with ARN {second['ShelfId']} not found.")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
