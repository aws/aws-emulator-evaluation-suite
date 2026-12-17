"""deploy-listener-certificate-getatt-id-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-listener-certificate-getatt-id-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "elbv2"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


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


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


# ---- Check-specific ----

_CHANGE_SET = "sim2real-attach"
_NO_ID_ATTRIBUTE = (
    "ValidationError",
    "Template error: resource Attach does not support attribute type Id in Fn::GetAtt",
)


def _template(attach_output: dict) -> str:
    """An HTTPS Listener and a ListenerCertificate on it; Outputs carry ``attach_output``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"BalancerArn": {"Type": "String"}, "ServerCert": {"Type": "String"},
                       "ExtraCert": {"Type": "String"}},
        "Resources": {
            "Tls": {"Type": "AWS::ElasticLoadBalancingV2::Listener", "Properties": {
                "LoadBalancerArn": {"Ref": "BalancerArn"}, "Port": 443, "Protocol": "HTTPS",
                "Certificates": [{"CertificateArn": {"Ref": "ServerCert"}}],
                "DefaultActions": [{"Type": "fixed-response", "FixedResponseConfig": {
                    "StatusCode": "204"}}]}},
            "Attach": {"Type": "AWS::ElasticLoadBalancingV2::ListenerCertificate", "Properties": {
                "ListenerArn": {"Ref": "Tls"},
                "Certificates": [{"CertificateArn": {"Ref": "ExtraCert"}}]}},
        },
        "Outputs": {"TlsArn": {"Value": {"Fn::GetAtt": ["Tls", "ListenerArn"]}},
                    "Attach": {"Value": attach_output}},
    })


def _parameters(ctx) -> list:
    """ARNs in the caller's own account and Region; a change set that is never run reads none."""
    prefix = f"arn:aws:{{}}:{ctx.region}:{ctx.account}"
    values = {
        "BalancerArn": prefix.format("elasticloadbalancing")
        + ":loadbalancer/app/sim2real-attach/0123456789abcdef",
        "ServerCert": prefix.format("acm") + ":certificate/00000000-0000-4000-8000-000000000001",
        "ExtraCert": prefix.format("acm") + ":certificate/00000000-0000-4000-8000-000000000002",
    }
    return [{"ParameterKey": k, "ParameterValue": v} for k, v in values.items()]


def _change_set(ctx, cf, name: str, template: str) -> dict:
    """CreateChangeSet CREATE (cleanup registered first) and its terminal DescribeChangeSet."""
    ctx.on_cleanup(lambda: delete_stack_named(cf, name))
    created = cf.create_change_set(StackName=name, ChangeSetName=_CHANGE_SET,
                                   ChangeSetType="CREATE", TemplateBody=template,
                                   Parameters=_parameters(ctx),
                                   Tags=[{"Key": "sim2real", "Value": name}])
    return until(lambda: cf.describe_change_set(ChangeSetName=created["Id"]),
                 lambda cs: cs["Status"] in ("CREATE_COMPLETE", "FAILED"))


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ListenerCertificate exposes no Id attribute: Fn::GetAtt on it fails template validation.

    No stack is created, while the same template reading the attachment through Ref is accepted.
    """
    cf = ctx.client("cloudformation")

    good = ctx.unique_name("sim2real-xsvc-lcref-")
    change_set = _change_set(ctx, cf, good, _template({"Ref": "Attach"}))
    assert change_set["Status"] == "CREATE_COMPLETE", (
        f"the Ref template's change set ended {change_set['Status']!r}"
    )
    planned = sorted((c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"],
                      c["ResourceChange"]["ResourceType"]) for c in change_set["Changes"])
    assert planned == [
        ("Attach", "Add", "AWS::ElasticLoadBalancingV2::ListenerCertificate"),
        ("Tls", "Add", "AWS::ElasticLoadBalancingV2::Listener"),
    ], f"the Ref template plans {planned!r}"

    bad = ctx.unique_name("sim2real-xsvc-lcid-")
    expect_error(
        lambda: _change_set(ctx, cf, bad, _template({"Fn::GetAtt": ["Attach", "Id"]})),
        *_NO_ID_ATTRIBUTE,
    )
    try:
        found = cf.describe_stacks(StackName=bad)
    except ClientError as exc:
        err = exc.response["Error"]
        masked = (err.get("Code"), err.get("Message", "").replace(bad, "<stack>"))
        assert masked == ("ValidationError", "Stack with id <stack> does not exist"), (
            f"the rejected template's stack name reads {masked!r}"
        )
    else:
        raise AssertionError(f"the rejected template left a stack: {found['Stacks']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
