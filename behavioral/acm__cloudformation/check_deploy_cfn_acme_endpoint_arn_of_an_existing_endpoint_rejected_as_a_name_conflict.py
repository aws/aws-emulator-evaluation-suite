"""deploy-cfn-acme-endpoint-arn-of-an-existing-endpoint-rejected-as-a-name-conflict."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-acme-endpoint-arn-of-an-existing-endpoint-rejected-as-a-name-conflict"
GROUP = "deploy"
SERVICES = ["acm", "cloudformation"]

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


# ---- Check-specific: the template, then run(). ----

_ALGORITHMS = ["EC_prime256v1"]


def _template(owner, endpoint_arn=None):
    """One ACME endpoint tagged with ``owner``; ``endpoint_arn`` also sets its AcmeEndpointArn."""
    props = {
        "AuthorizationBehavior": "PRE_APPROVED",
        "CertificateAuthority": {"PublicCertificateAuthority": {"AllowedKeyAlgorithms": _ALGORITHMS}},
        "Contact": "NOT_REQUIRED",
        "Tags": [{"Key": "sim2real-owner", "Value": owner}],
    }
    if endpoint_arn is not None:
        props["AcmeEndpointArn"] = endpoint_arn
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Endpoint": {"Type": "AWS::CertificateManager::AcmeEndpoint",
                                   "Properties": props}},
        "Outputs": {"EndpointArn": {"Value": {"Fn::GetAtt": ["Endpoint", "AcmeEndpointArn"]}}},
    })


def _owned_endpoints(acm, owner):
    """ARNs of every listed endpoint whose sim2real-owner tag is ``owner``."""
    owned = []
    for ep in paginate(acm, "list_acme_endpoints", "AcmeEndpoints"):
        tag_list = acm.list_tags_for_resource(ResourceArn=ep["AcmeEndpointArn"]).get("Tags", [])
        if {"Key": "sim2real-owner", "Value": owner} in tag_list:
            owned.append(ep["AcmeEndpointArn"])
    return owned


def _delete_endpoint(acm, arn):
    """Teardown for an endpoint the refused stack should never have made; a failed delete raises."""
    try:
        acm.delete_acme_endpoint(AcmeEndpointArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A template whose AcmeEndpointArn names an endpoint that exists fails early validation.

    The stack rolls back with NAME_CONFLICT_VALIDATION, makes no endpoint and leaves the existing
    one as it was; the same template without that ARN deploys.
    """
    cf = ctx.client("cloudformation")
    acm = ctx.client("acm")
    good_stack = ctx.unique_name("sim2real-xsvc-acmeep-dup-good-")
    bad_stack = ctx.unique_name("sim2real-xsvc-acmeep-dup-bad-")

    good_id = create_stack(ctx, cf, good_stack, _template(good_stack))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    existing = stack_outputs(cf, good_id)["EndpointArn"]
    listed = until(lambda: _owned_endpoints(acm, good_stack), bool)
    assert listed == [existing], (
        f"ListAcmeEndpoints holds {len(listed)} endpoint(s) of the control stack; "
        f"its GetAtt ARN among them: {existing in listed!r}"
    )

    bad_id = create_stack(ctx, cf, bad_stack, _template(bad_stack, existing))
    status = wait_stack(cf, bad_id)
    stray = _owned_endpoints(acm, bad_stack)
    for arn in stray:
        ctx.on_cleanup(lambda a=arn: _delete_endpoint(acm, a))
    assert status == "ROLLBACK_COMPLETE", (
        f"stack naming an existing endpoint ended {status!r}: "
        f"{decisive_rows(stack_events(cf, bad_id))!r}"
    )
    rows = validation_rows(cf, bad_id)
    fields = [row[:4] + row[5:] for row in rows]
    want = [("Endpoint", "NAME_CONFLICT_VALIDATION", "FAILED", "FAIL", "/Resources/Endpoint")]
    assert fields == want, f"early validation rows {rows!r}, expected {want!r}"
    reason = rows[0][4] or ""
    prefix = "Resource of type 'AWS::CertificateManager::AcmeEndpoint' with identifier '"
    suffix = f"{existing}' already exists."
    assert reason.startswith(prefix) and reason.endswith(suffix), (
        f"validation reason {reason!r}, expected {prefix!r}...{suffix!r}"
    )
    assert decisive_rows(stack_events(cf, bad_id), "Endpoint") == [], (
        "the refused stack started creating its Endpoint resource"
    )
    assert stray == [], f"the refused stack made {len(stray)} endpoint(s)"

    # The endpoint the refused template named still belongs to the control stack, unchanged.
    tag_list = acm.list_tags_for_resource(ResourceArn=existing).get("Tags", [])
    owner_tags = [t for t in tag_list if t["Key"] == "sim2real-owner"]
    assert owner_tags == [{"Key": "sim2real-owner", "Value": good_stack}], (
        f"the existing endpoint's owner tag reads {owner_tags!r}"
    )
    described = acm.describe_acme_endpoint(AcmeEndpointArn=existing)["AcmeEndpoint"]
    got = described["CertificateAuthority"]
    assert got == {"PublicCertificateAuthority": {"AllowedKeyAlgorithms": _ALGORITHMS}}, (
        f"the existing endpoint's CertificateAuthority reads {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
