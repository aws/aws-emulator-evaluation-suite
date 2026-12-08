"""deploy-license-configuration-round-trip-update-in-place-then-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-license-configuration-round-trip-update-in-place-then-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "license-manager"]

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

    Grade the error afterwards; a success past the deadline fails.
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


def _call(fn, tries=5):
    """``fn()`` with License Manager's request-rate refusal retried a bounded number of times."""
    for attempt in range(tries):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RateLimitExceededException":
                raise
            if attempt == tries - 1:
                raise
            time.sleep(1.5 * (attempt + 1))


def _config_template(name, description, count, enforced):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Seats": {"Type": "AWS::LicenseManager::LicenseConfiguration", "Properties": {
            "Name": name,
            "Description": description,
            "LicenseCountingType": "vCPU",
            "LicenseCount": count,
            "LicenseCountHardLimit": enforced,
            "LicenseRules": ["#minimumVcpus=1", "#maximumVcpus=32"],
            "Tags": [{"Key": "sim2real-seats", "Value": name}],
        }}},
        "Outputs": {
            "SeatsRef": {"Value": {"Ref": "Seats"}},
            "SeatsArn": {"Value": {"Fn::GetAtt": ["Seats", "LicenseConfigurationArn"]}},
            "SeatsId": {"Value": {"Fn::GetAtt": ["Seats", "LicenseConfigurationId"]}},
            "SeatsOwner": {"Value": {"Fn::GetAtt": ["Seats", "OwnerAccountId"]}},
            "SeatsStatus": {"Value": {"Fn::GetAtt": ["Seats", "Status"]}},
        },
    })


def _vcpu_configs(lm):
    """Every vCPU-counted license configuration of the caller, all pages read."""
    found, token = [], None
    while True:
        kw = {"Filters": [{"Name": "licenseCountingType", "Values": ["vCPU"]}], "MaxResults": 50}
        if token:
            kw["NextToken"] = token
        page = _call(lambda kw=kw: lm.list_license_configurations(**kw))
        found.extend(page["LicenseConfigurations"])
        token = page.get("NextToken")
        if not token:
            return found


def _settings(cfg):
    keys = ("Name", "Description", "LicenseCountingType", "LicenseCount",
            "LicenseCountHardLimit", "LicenseRules")
    return {k: cfg.get(k) for k in keys}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's license configuration reads back through License Manager, updates in place, and goes.

    Its settings, tags, Ref and attributes match the service; an update of count, limit and
    description keeps the same ARN; deleting the stack leaves the ARN refused as invalid.
    """
    cf = ctx.client("cloudformation")
    lm = ctx.client("license-manager")
    stack = ctx.unique_name("sim2real-cfnlmc-rt-")
    name = ctx.unique_name("sim2real-cfnlmc-seats-")

    stack_id = create_stack(ctx, cf, stack, _config_template(name, "six vCPU seats", 6, False))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    ref = out["SeatsRef"]
    partition = stack_id.split(":")[1]
    prefix = f"arn:{partition}:license-manager:{ctx.region}:{ctx.account}:license-configuration:"
    assert ref.startswith(prefix) and len(ref) > len(prefix), (
        f"Ref is not a license-configuration ARN of this account and Region: {len(ref)} chars"
    )
    assert out["SeatsArn"] == ref, "GetAtt LicenseConfigurationArn differs from the Ref"

    # The Ref against an independent listing, never only a read keyed by it.
    mine = until(lambda: [c for c in _vcpu_configs(lm) if c["Name"] == name], bool)
    assert [c["LicenseConfigurationArn"] for c in mine] == [ref], (
        f"listing found {len(mine)} configuration(s) named for this run, expected the Ref alone"
    )
    cfg = _call(lambda: lm.get_license_configuration(LicenseConfigurationArn=ref))
    want = {"Name": name, "Description": "six vCPU seats", "LicenseCountingType": "vCPU",
            "LicenseCount": 6, "LicenseCountHardLimit": False,
            "LicenseRules": ["#minimumVcpus=1", "#maximumVcpus=32"]}
    got = _settings(cfg)
    assert got == want, f"service reads {got!r}, template declared {want!r}"
    attrs = (out["SeatsId"], out["SeatsOwner"], out["SeatsStatus"])
    service = (cfg["LicenseConfigurationId"], cfg["OwnerAccountId"], cfg["Status"])
    assert attrs == service, "GetAtt Id, OwnerAccountId and Status differ from the service read"
    assert (cfg["OwnerAccountId"] == ctx.account, cfg["Status"]) == (True, "AVAILABLE"), (
        f"owner is the caller: {cfg['OwnerAccountId'] == ctx.account}, status {cfg['Status']!r}"
    )
    assert ref.endswith(":" + cfg["LicenseConfigurationId"]), "ARN does not end with the Id"
    tag_rows = _call(lambda: lm.list_tags_for_resource(ResourceArn=ref))["Tags"]
    tag_map = {t["Key"]: t["Value"] for t in tag_rows}
    want_tags = {"sim2real": stack, "sim2real-seats": name, "aws:cloudformation:stack-name": stack,
                 "aws:cloudformation:logical-id": "Seats", "aws:cloudformation:stack-id": stack_id}
    assert tag_map == want_tags, f"tag keys {sorted(tag_map)!r}, equal {tag_map == want_tags}"

    # In-place update of the mutable properties: the same ARN carries the new values.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_config_template(name, "ten enforced vCPU seats", 10, True))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"update ended {status!r}"
    assert stack_outputs(cf, stack_id)["SeatsRef"] == ref, "update replaced the configuration"
    after = until(lambda: _call(lambda: lm.get_license_configuration(LicenseConfigurationArn=ref)),
                  lambda c: c.get("LicenseCount") == 10)
    want.update({"Description": "ten enforced vCPU seats", "LicenseCount": 10,
                 "LicenseCountHardLimit": True})
    got = _settings(after)
    assert got == want, f"after update the service reads {got!r}, expected {want!r}"
    assert after["LicenseConfigurationId"] == cfg["LicenseConfigurationId"], "Id changed on update"

    delete_stack(cf, stack_id)
    until_raises(lambda: _call(lambda: lm.get_license_configuration(LicenseConfigurationArn=ref)))
    try:
        stale = lm.get_license_configuration(LicenseConfigurationArn=ref)
    except ClientError as exc:
        err = exc.response["Error"]
        # The ARN is masked so the graded message carries no run-specific identity.
        got = (err.get("Code"), err.get("Message", "").replace(ref, "<arn>"))
        want_err = ("InvalidParameterValueException", "Invalid license configuration ARN <arn>.")
        assert got == want_err, f"read of the deleted configuration refused as {got!r}"
    else:
        raise AssertionError(f"deleted configuration still reads: {stale.get('Status')!r}")
    gone = until(lambda: [c for c in _vcpu_configs(lm) if c["Name"] == name], lambda r: r == [])
    assert gone == [], f"{len(gone)} configuration(s) named for this run still listed after delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
