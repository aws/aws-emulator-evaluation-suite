"""deploy-cfn-acme-domain-validation-prevalidation-change-plans-a-conditional-replacement."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-acme-domain-validation-prevalidation-change-plans-a-conditional-replacement"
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

_NARROW = {"ExactDomain": "ENABLED", "Subdomains": "DISABLED", "Wildcards": "DISABLED"}
_WIDE = {"ExactDomain": "ENABLED", "Subdomains": "ENABLED", "Wildcards": "DISABLED"}


def _template(owner, domain, zone_id, scope):
    """One endpoint and one domain validation of ``domain`` whose CNAME goes into ``zone_id``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Endpoint": {"Type": "AWS::CertificateManager::AcmeEndpoint", "Properties": {
                "AuthorizationBehavior": "PRE_APPROVED",
                "CertificateAuthority": {
                    "PublicCertificateAuthority": {"AllowedKeyAlgorithms": ["RSA_2048"]}},
                "Contact": "NOT_REQUIRED",
                "Tags": [{"Key": "sim2real-owner", "Value": owner}],
            }},
            "Validation": {"Type": "AWS::CertificateManager::AcmeDomainValidation", "Properties": {
                "AcmeEndpointArn": {"Fn::GetAtt": ["Endpoint", "AcmeEndpointArn"]},
                "DomainName": domain,
                "PrevalidationOptions": {
                    "DnsPrevalidation": {"DomainScope": scope, "HostedZoneId": zone_id}},
            }},
        },
        "Outputs": {
            "Endpoint": {"Value": {"Fn::GetAtt": ["Endpoint", "AcmeEndpointArn"]}},
            "ValidationArn": {"Value": {"Fn::GetAtt": ["Validation", "Arn"]}},
        },
    })


def _record_sets(route53, zone_id):
    return [r for page in route53.get_paginator("list_resource_record_sets").paginate(
        HostedZoneId=zone_id) for r in page["ResourceRecordSets"]]


def _drop_zone(route53, zone_id, apex, timeout_s=120.0):
    """Delete every record set but the apex NS and SOA, then the zone; a failed delete raises.

    The validation's CNAME is written and removed outside this check, so a zone that still
    answers HostedZoneNotEmpty is emptied again, with backoff, until the deadline.
    """
    deadline = time.monotonic() + timeout_s
    delay = 2.0
    for _ in range(8):
        extra = [r for r in _record_sets(route53, zone_id)
                 if not (r["Name"] == apex and r["Type"] in ("NS", "SOA"))]
        if extra:
            try:
                route53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={
                    "Changes": [{"Action": "DELETE", "ResourceRecordSet": r} for r in extra]})
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "InvalidChangeBatch":
                    raise
        try:
            route53.delete_hosted_zone(Id=zone_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchHostedZone":
                return
            if code != "HostedZoneNotEmpty" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError(f"hosted zone still not empty after {timeout_s:.0f}s")


def _zone(ctx, route53, name):
    """A public hosted zone for ``name``, tagged, deleted at the end; returns its bare id."""
    zone_id = route53.create_hosted_zone(
        Name=name, CallerReference=ctx.unique_name("sim2real-xsvc-acmedv-ref-"),
        HostedZoneConfig={"Comment": "sim2real", "PrivateZone": False},
    )["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(lambda z=zone_id: _drop_zone(route53, z, f"{name}."))
    route53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id,
                                     AddTags=[{"Key": "sim2real", "Value": CHECK}])
    return zone_id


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
    """Any change inside an AcmeDomainValidation's PrevalidationOptions, a new HostedZoneId or a
    wider DomainScope, plans the same conditional replacement; planning leaves ACM unchanged.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-certificatemanager-acmedomainvalidation.html
    """
    cf = ctx.client("cloudformation")
    acm = ctx.client("acm")
    route53 = ctx.client("route53")
    stack = ctx.unique_name("sim2real-xsvc-acmedv-zone-")
    domain = f"{stack}.test"
    first = _zone(ctx, route53, domain)
    second = _zone(ctx, route53, domain)

    stack_id = create_stack(ctx, cf, stack, _template(stack, domain, first, _NARROW))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    validation = out["ValidationArn"]
    dv = acm.describe_acme_domain_validation(AcmeDomainValidationArn=validation)["AcmeDomainValidation"]
    dns = dv["PrevalidationDetails"]["DnsPrevalidation"]
    assert (dns["HostedZoneId"] == first, dns["DomainScope"]) == (True, _NARROW), (
        f"the validation names the first zone: {dns['HostedZoneId'] == first!r}; "
        f"scope {dns['DomainScope']!r}"
    )

    widened = _plan(cf, stack_id, "sim2real-widen", _template(stack, domain, first, _WIDE))
    moved = _plan(cf, stack_id, "sim2real-rezone", _template(stack, domain, second, _NARROW))
    want = ("CREATE_COMPLETE",
            [("Validation", "Modify", "Conditional", [("PrevalidationOptions", "Conditionally")])])
    assert widened == want, f"widening the DomainScope plans {widened!r}, expected {want!r}"
    assert moved == want, f"moving to the second zone plans {moved!r}, expected {want!r}"

    # Planning is not deploying: the stack and the validation ACM describes are as created.
    stack_now = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    assert stack_now == "CREATE_COMPLETE", f"planning moved the stack to {stack_now!r}"
    assert stack_outputs(cf, stack_id) == out, "planning changed the stack's outputs"
    dv = acm.describe_acme_domain_validation(AcmeDomainValidationArn=validation)["AcmeDomainValidation"]
    dns = dv["PrevalidationDetails"]["DnsPrevalidation"]
    assert (dns["HostedZoneId"] == first, dns["DomainScope"]) == (True, _NARROW), (
        f"after planning the validation names the first zone: {dns['HostedZoneId'] == first!r}; "
        f"scope {dns['DomainScope']!r}"
    )
    listed = [v["AcmeDomainValidationArn"] for v in paginate(
        acm, "list_acme_domain_validations", "AcmeDomainValidations", AcmeEndpointArn=out["Endpoint"])]
    assert listed == [validation], f"the endpoint lists {len(listed)} validation(s) after planning"

    delete_stack(cf, stack_id)
    until_raises(lambda: acm.describe_acme_domain_validation(AcmeDomainValidationArn=validation))
    not_found = ("ResourceNotFoundException", "Could not find ACME domain validation ",
                 f"{validation}.")
    _expect_error(lambda: acm.describe_acme_domain_validation(AcmeDomainValidationArn=validation), *not_found)

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
