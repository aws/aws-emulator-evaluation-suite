"""deploy-cfn-acme-endpoint-templated-arn-ignored-for-the-service-minted-arn."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-acme-endpoint-templated-arn-ignored-for-the-service-minted-arn"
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

def _template(owner, endpoint_id):
    """One ACME endpoint tagged with ``owner`` whose template also sets AcmeEndpointArn."""
    endpoint_arn = {"Fn::Sub": "arn:${AWS::Partition}:acm:${AWS::Region}:${AWS::AccountId}"
                               f":acme-endpoint/{endpoint_id}"}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Endpoint": {
            "Type": "AWS::CertificateManager::AcmeEndpoint",
            "Properties": {
                "AcmeEndpointArn": endpoint_arn,
                "AuthorizationBehavior": "PRE_APPROVED",
                "CertificateAuthority": {
                    "PublicCertificateAuthority": {"AllowedKeyAlgorithms": ["RSA_2048"]}},
                "Contact": "NOT_REQUIRED",
                "Tags": [{"Key": "sim2real-owner", "Value": owner}],
            },
        }},
        "Outputs": {
            "EndpointRef": {"Value": {"Ref": "Endpoint"}},
            "EndpointArn": {"Value": {"Fn::GetAtt": ["Endpoint", "AcmeEndpointArn"]}},
        },
    })


def _owned_endpoints(acm, owner):
    """ARNs of every listed endpoint whose sim2real-owner tag is ``owner``."""
    owned = []
    for ep in paginate(acm, "list_acme_endpoints", "AcmeEndpoints"):
        tag_list = acm.list_tags_for_resource(ResourceArn=ep["AcmeEndpointArn"]).get("Tags", [])
        if {"Key": "sim2real-owner", "Value": owner} in tag_list:
            owned.append(ep["AcmeEndpointArn"])
    return owned


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` where a failed delete raises, unless it is one of ``not_found``."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_endpoint(acm, arn, timeout_s=180.0):
    """Delete the endpoint and poll until DescribeAcmeEndpoint stops finding it."""
    acm.delete_acme_endpoint(AcmeEndpointArn=arn)
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            acm.describe_acme_endpoint(AcmeEndpointArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"endpoint still described {timeout_s:.0f}s after its delete")
        time.sleep(2)


def _expect_error(fn, code, prefix, suffix):
    """Assert ``fn()`` is refused with ``code``, its message opening ``prefix`` and closing ``suffix``."""
    try:
        result = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        assert error.get("Code") == code, f"expected {code!r}, got {error.get('Code')!r}"
        message = error.get("Message") or ""
        assert message.startswith(prefix) and message.endswith(suffix), (
            f"expected a message {prefix!r}...{suffix!r}, got {message!r}"
        )
        return
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An AcmeEndpointArn written into a template is ignored: ACM mints the endpoint's own ARN.

    GetAtt and Ref return the minted ARN, which ACM lists and deletes; the templated ARN names none.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-certificatemanager-acmeendpoint.html
    """
    cf = ctx.client("cloudformation")
    acm = ctx.client("acm")
    stack = ctx.unique_name("sim2real-xsvc-acmeep-arn-")
    endpoint_id = str(uuid.uuid4())

    stack_id = create_stack(ctx, cf, stack, _template(stack, endpoint_id))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    partition = stack_id.split(":")[1]
    prefix = f"arn:{partition}:acm:{ctx.region}:{ctx.account}:acme-endpoint/"
    templated = prefix + endpoint_id
    out = stack_outputs(cf, stack_id)
    minted = out["EndpointArn"]
    # Deleting this stack leaves the endpoint in place, so the endpoint is deleted through ACM.
    ctx.on_cleanup(_teardown(lambda arn=minted: _delete_endpoint(acm, arn),
                             "ResourceNotFoundException"))
    assert minted != templated, "GetAtt AcmeEndpointArn returned the ARN the template set"
    assert out["EndpointRef"] == minted, "Ref and GetAtt AcmeEndpointArn name different endpoints"
    assert minted.startswith(prefix) and len(minted) > len(prefix), (
        f"GetAtt AcmeEndpointArn is not an acme-endpoint ARN of this account and Region "
        f"({len(minted)} chars)"
    )

    # The minted ARN is the one ACM lists for this stack's endpoint, and it describes as created.
    listed = until(lambda: _owned_endpoints(acm, stack), bool)
    assert listed == [minted], (
        f"ListAcmeEndpoints holds {len(listed)} endpoint(s) tagged by the stack; "
        f"the GetAtt ARN among them: {minted in listed!r}"
    )
    described = acm.describe_acme_endpoint(AcmeEndpointArn=minted)["AcmeEndpoint"]
    got = (described["AcmeEndpointArn"] == minted, described["AuthorizationBehavior"],
           described["Contact"], described["CertificateAuthority"])
    want = (True, "PRE_APPROVED", "NOT_REQUIRED",
            {"PublicCertificateAuthority": {"AllowedKeyAlgorithms": ["RSA_2048"]}})
    assert got == want, f"DescribeAcmeEndpoint read {got!r}, expected {want!r}"

    # The ARN the template carried was never used for an endpoint.
    not_found = ("ResourceNotFoundException", "Could not find ACME endpoint ", f"{templated}.")
    _expect_error(lambda: acm.describe_acme_endpoint(AcmeEndpointArn=templated), *not_found)

    acm.delete_acme_endpoint(AcmeEndpointArn=minted)
    until_raises(lambda: acm.describe_acme_endpoint(AcmeEndpointArn=minted), timeout_s=180.0)
    not_found = ("ResourceNotFoundException", "Could not find ACME endpoint ", f"{minted}.")
    _expect_error(lambda: acm.describe_acme_endpoint(AcmeEndpointArn=minted), *not_found)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
