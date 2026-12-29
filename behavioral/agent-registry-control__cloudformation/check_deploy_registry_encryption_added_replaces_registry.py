"""deploy-registry-encryption-added-replaces-registry."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-registry-encryption-added-replaces-registry"
GROUP = "deploy"
SERVICES = ["agent-registry-control", "cloudformation"]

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


# ---- Check-specific: the template, then run(). ----


def _refusal(fn):
    """(Error.Code, Error.Message) of the ClientError ``fn()`` raises; a success fails."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call answered {answer!r}")


def _registry_template(registry_name, key_arn=None):
    """One registry; ``key_arn`` adds the customer-managed EncryptionConfiguration."""
    props = {"Name": registry_name, "Description": "sim2real registry encryption replacement"}
    if key_arn is not None:
        props["EncryptionConfiguration"] = {"KmsKeyArn": key_arn}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Catalog": {"Type": "AWS::AgentRegistry::Registry", "Properties": props}},
        "Outputs": {
            "CatalogArn": {"Value": {"Ref": "Catalog"}},
            "CatalogId": {"Value": {"Fn::GetAtt": ["Catalog", "RegistryId"]}},
        },
    })


def _named(arc, name):
    """registryArn of every registry ListRegistries returns under ``name``."""
    return sorted(r["registryArn"] for r in paginate(arc, "list_registries", "registries")
                  if r["name"] == name)


def _retire_key(ctx, kms, arc, key_id, registry_ids):
    """Schedule the key's deletion only once every registry that used it reads not-found."""

    def undo():
        for reg_id in list(registry_ids):
            left = ctx.time_left()
            budget = 120.0 if left is None else max(10.0, min(120.0, left - 20.0))
            until_raises(lambda r=reg_id: arc.get_registry(registryId=r), budget)
        try:
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            if code == "KMSInvalidStateException" and state == "PendingDeletion":
                return
            raise

    return undo


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Adding EncryptionConfiguration to a stack's registry replaces it: a new registry of the same
    name holds the key, and the original registry is ResourceNotFound.
    """
    cfn = ctx.client("cloudformation")
    arc = ctx.client("agent-registry-control")
    kms = ctx.client("kms")
    stack = ctx.unique_name("sim2real-xsvc-arkms-")
    registry_name = ctx.unique_name("sim2real-xsvc-arkms-reg-")
    used_by = []

    key = kms.create_key(
        Description=f"{stack} registry encryption", KeyUsage="ENCRYPT_DECRYPT",
        KeySpec="SYMMETRIC_DEFAULT", Tags=[{"TagKey": "sim2real", "TagValue": stack}],
    )["KeyMetadata"]
    ctx.on_cleanup(_retire_key(ctx, kms, arc, key["KeyId"], used_by))
    key_arn = key["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/"
                        rf"{re.escape(key['KeyId'])}", key_arn), f"key ARN {key_arn!r}"

    stack_id = create_stack(ctx, cfn, stack, _registry_template(registry_name))
    status = wait_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}")
    first = stack_outputs(cfn, stack_id)
    used_by.append(first["CatalogId"])
    partition = stack_id.split(":")[1]
    assert first["CatalogArn"] == (f"arn:{partition}:agent-registry:{ctx.region}:{ctx.account}"
                                   f":registry/{first['CatalogId']}"), f"outputs {first!r}"
    listed = until(lambda: _named(arc, registry_name), bool)
    assert listed == [first["CatalogArn"]], f"ListRegistries under the name: {listed!r}"
    before = arc.get_registry(registryId=first["CatalogId"])
    assert "encryptionConfiguration" not in before, (
        f"registry without the property reads {before.get('encryptionConfiguration')!r}")

    # EncryptionConfiguration is create-only: adding it must build a new registry.
    cfn.update_stack(StackName=stack_id, TemplateBody=_registry_template(registry_name, key_arn))
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"encryption update ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}")
    second = stack_outputs(cfn, stack_id)
    used_by.append(second["CatalogId"])
    assert second["CatalogId"] != first["CatalogId"], (
        f"the registry kept its id {first['CatalogId']!r} across an encryption change")
    assert second["CatalogArn"] == (f"arn:{partition}:agent-registry:{ctx.region}:{ctx.account}"
                                    f":registry/{second['CatalogId']}"), f"outputs {second!r}"
    after = arc.get_registry(registryId=second["CatalogId"])
    got = (after["registryArn"], after["name"], after.get("encryptionConfiguration"))
    want = (second["CatalogArn"], registry_name, {"kmsKeyArn": key_arn})
    assert got == want, f"replacement registry reads {got!r}, expected {want!r}"
    listed = until(lambda: _named(arc, registry_name), lambda arns: arns == [second["CatalogArn"]])
    assert listed == [second["CatalogArn"]], f"ListRegistries under the name: {listed!r}"
    refused = _refusal(lambda: arc.get_registry(registryId=first["CatalogId"]))
    assert refused == ("ResourceNotFoundException", f"Registry with ARN {first['CatalogId']} not found."), (
        f"refusal {refused!r}")

    delete_stack(cfn, stack_id)
    until_raises(lambda: arc.get_registry(registryId=second["CatalogId"]))
    refused = _refusal(lambda: arc.get_registry(registryId=second["CatalogId"]))
    assert refused == ("ResourceNotFoundException", f"Registry with ARN {second['CatalogId']} not found."), (
        f"refusal {refused!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
