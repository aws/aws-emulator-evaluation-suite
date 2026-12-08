"""deploy-iot-encryptionconfiguration-aws-owned-key-read-back-then-default-after-delete."""
from __future__ import annotations

import datetime
import json
import time

from behavioral_harness import tags

CHECK = "deploy-iot-encryptionconfiguration-aws-owned-key-read-back-then-default-after-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "iot"]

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


# ---- Check-specific: the template, then run(). ----

_OWNED = "AWS_OWNED_KMS_KEY"


def _template():
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Encryption": {"Type": "AWS::IoT::EncryptionConfiguration",
                                     "Properties": {"EncryptionType": _OWNED}}},
        "Outputs": {
            "EncryptionRef": {"Value": {"Ref": "Encryption"}},
            "EncryptionAccount": {"Value": {"Fn::GetAtt": ["Encryption", "AccountId"]}},
        },
    })


def _key_fields(described):
    return {k: described.get(k) for k in ("encryptionType", "kmsKeyArn", "kmsAccessRoleArn")}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control",
      "resource:account-singleton:iot-encryption-configuration")
def run(ctx) -> None:
    """A stack's IoT encryption configuration on the AWS owned key is the account's, read through IoT.

    Ref and GetAtt AccountId are the account; after the stack is deleted IoT still reads the default.
    """
    cf = ctx.client("cloudformation")
    iot = ctx.client("iot")
    default = {"encryptionType": _OWNED, "kmsKeyArn": None, "kmsAccessRoleArn": None}

    # The configuration is account-wide: this check writes only the AWS owned key, so it starts
    # from that state and leaves it there.
    prior_full = iot.describe_encryption_configuration()
    prior = _key_fields(prior_full)
    assert prior == default, f"account encryption configuration reads {prior!r}, expected {default!r}"
    stamp = prior_full.get("lastModifiedDate")
    assert isinstance(stamp, datetime.datetime), (
        f"lastModifiedDate reads {type(stamp).__name__}, expected a timestamp"
    )

    stack = ctx.unique_name("sim2real-cfniotenc-")
    stack_id = create_stack(ctx, cf, stack, _template())
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Encryption"
    )["StackResourceDetail"]["PhysicalResourceId"]
    got = (out["EncryptionRef"], out["EncryptionAccount"], physical)
    assert got == (ctx.account,) * 3, f"Ref, GetAtt AccountId and physical id {got!r}"

    described = iot.describe_encryption_configuration()
    assert _key_fields(described) == default, (
        f"IoT reads {_key_fields(described)!r} under the stack, expected {default!r}"
    )
    # Declaring the key the account already uses changes nothing, so the configuration's
    # modification time stays where it was.
    assert described.get("lastModifiedDate") == stamp, (
        f"lastModifiedDate moved from {stamp!r} to {described.get('lastModifiedDate')!r}"
    )

    delete_stack(cf, stack_id)
    rows = decisive_rows(stack_events(cf, stack_id), "Encryption")
    assert is_subsequence([("Encryption", "CREATE_COMPLETE"), ("Encryption", "DELETE_COMPLETE")],
                          rows), f"resource rows {rows!r}"
    after_full = iot.describe_encryption_configuration()
    after = _key_fields(after_full)
    assert after == default, f"after the stack delete IoT reads {after!r}, expected {default!r}"
    assert after_full.get("lastModifiedDate") == stamp, (
        f"the stack delete moved lastModifiedDate to {after_full.get('lastModifiedDate')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
