"""deploy-cfn-acme-domain-validation-endpoint-change-plans-a-replacement."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-acme-domain-validation-endpoint-change-plans-a-replacement"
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

_SCOPE = {"ExactDomain": "ENABLED", "Subdomains": "DISABLED", "Wildcards": "DISABLED"}


def _endpoint(owner):
    return {"Type": "AWS::CertificateManager::AcmeEndpoint", "Properties": {
        "AuthorizationBehavior": "PRE_APPROVED",
        "CertificateAuthority": {"PublicCertificateAuthority": {"AllowedKeyAlgorithms": ["RSA_2048"]}},
        "Contact": "NOT_REQUIRED",
        "Tags": [{"Key": "sim2real-owner", "Value": owner}],
    }}


def _template(owner, domain, attached_to, label):
    """Endpoints First and Second, and one domain validation of ``domain`` on ``attached_to``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "First": _endpoint(owner),
            "Second": _endpoint(owner),
            "Validation": {"Type": "AWS::CertificateManager::AcmeDomainValidation", "Properties": {
                "AcmeEndpointArn": {"Fn::GetAtt": [attached_to, "AcmeEndpointArn"]},
                "DomainName": domain,
                "PrevalidationOptions": {"DnsPrevalidation": {"DomainScope": _SCOPE}},
                "Tags": [{"Key": "sim2real-label", "Value": label}],
            }},
        },
        "Outputs": {
            "First": {"Value": {"Fn::GetAtt": ["First", "AcmeEndpointArn"]}},
            "Second": {"Value": {"Fn::GetAtt": ["Second", "AcmeEndpointArn"]}},
            "ValidationRef": {"Value": {"Ref": "Validation"}},
            "ValidationArn": {"Value": {"Fn::GetAtt": ["Validation", "Arn"]}},
        },
    })


def _validations(acm, endpoint_arn, domain):
    """ARNs of the endpoint's listed domain validations of ``domain``."""
    return [v["AcmeDomainValidationArn"] for v in paginate(
        acm, "list_acme_domain_validations", "AcmeDomainValidations", AcmeEndpointArn=endpoint_arn)
        if v["DomainName"] == domain]


def _plan(cf, stack_id, name, template, timeout_s=120.0):
    """``(status, rows)`` of an UPDATE change set: one row per planned resource change."""
    change_set_id = cf.create_change_set(
        StackName=stack_id, ChangeSetName=name, ChangeSetType="UPDATE",
        TemplateBody=template)["Id"]
    deadline = time.monotonic() + timeout_s
    while True:
        described = cf.describe_change_set(ChangeSetName=change_set_id)
        if described["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return described["Status"], [
                (c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"],
                 c["ResourceChange"].get("Replacement"),
                 [(d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
                  for d in c["ResourceChange"].get("Details", [])])
                for c in described["Changes"]]
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {described['Status']!r} after {timeout_s:.0f}s")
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


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Pointing an AcmeDomainValidation at another endpoint plans a replacement (AcmeEndpointArn
    always recreates), while a tag change on it plans an in-place modify; neither plan alters ACM.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-certificatemanager-acmedomainvalidation.html
    """
    cf = ctx.client("cloudformation")
    acm = ctx.client("acm")
    stack = ctx.unique_name("sim2real-xsvc-acmedv-move-")
    domain = f"{stack}.example.com"

    stack_id = create_stack(ctx, cf, stack, _template(stack, domain, "First", "one"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    validation = out["ValidationArn"]
    assert out["ValidationRef"] == validation, "Ref and GetAtt Arn of the validation differ"
    assert validation.startswith(f"{out['First']}/acme-domain-validation/"), (
        "GetAtt Arn of the validation is not under the First endpoint"
    )
    listed = until(lambda: _validations(acm, out["First"], domain), bool)
    assert listed == [validation], f"First lists {len(listed)} validation(s) of the domain"
    assert _validations(acm, out["Second"], domain) == [], "Second lists a validation of the domain"

    # The twin plan: a tag is updatable in place, so the same resource is modified, not recreated.
    in_place = _plan(cf, stack_id, "sim2real-retag", _template(stack, domain, "First", "two"))
    assert in_place == ("CREATE_COMPLETE", [("Validation", "Modify", "False", [("Tags", "Never")])]), (
        f"a tag change on the validation plans {in_place!r}"
    )
    moved = _plan(cf, stack_id, "sim2real-move", _template(stack, domain, "Second", "one"))
    want = ("CREATE_COMPLETE", [("Validation", "Modify", "True", [("AcmeEndpointArn", "Always")])])
    assert moved == want, f"moving the validation to Second plans {moved!r}, expected {want!r}"

    # Planning is not deploying: the stack, its outputs and ACM's validations are unchanged.
    stack_now = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    assert stack_now == "CREATE_COMPLETE", f"planning moved the stack to {stack_now!r}"
    assert stack_outputs(cf, stack_id) == out, "planning changed the stack's outputs"
    dv = acm.describe_acme_domain_validation(AcmeDomainValidationArn=validation)["AcmeDomainValidation"]
    got = (dv["AcmeEndpointArn"] == out["First"], dv["DomainName"],
           dv["PrevalidationDetails"]["DnsPrevalidation"]["DomainScope"])
    assert got == (True, domain, _SCOPE), f"the validation reads {got!r} after planning"
    dv_tags = acm.list_tags_for_resource(ResourceArn=validation).get("Tags", [])
    labels = [t for t in dv_tags if t["Key"] == "sim2real-label"]
    assert labels == [{"Key": "sim2real-label", "Value": "one"}], f"the validation's label is {labels!r}"
    assert _validations(acm, out["Second"], domain) == [], "planning created a validation on Second"

    delete_stack(cf, stack_id)
    until_raises(lambda: acm.describe_acme_domain_validation(AcmeDomainValidationArn=validation))
    not_found = ("ResourceNotFoundException", "Could not find ACME domain validation ",
                 f"{validation}.")
    _expect_error(lambda: acm.describe_acme_domain_validation(AcmeDomainValidationArn=validation), *not_found)

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
