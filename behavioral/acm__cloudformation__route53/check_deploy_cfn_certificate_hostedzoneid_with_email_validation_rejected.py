"""deploy-cfn-certificate-hostedzoneid-with-email-validation-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-certificate-hostedzoneid-with-email-validation-rejected"
GROUP = "deploy"
SERVICES = ["acm", "cloudformation", "route53"]


def _until(fetch, satisfied, *, budget_s, interval_s, what):
    """Return ``fetch()`` once ``satisfied`` of it holds; raise naming the last value otherwise."""
    deadline = time.monotonic() + budget_s
    last = None
    while time.monotonic() < deadline:
        last = fetch()
        if satisfied(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{what} did not hold within {budget_s}s; last seen {last!r}")


def _retire_zone(route53, zone_id):
    """Strip every non-apex record from ``zone_id`` and delete it; already-gone is fine."""
    try:
        others = [
            r
            for r in route53.list_resource_record_sets(HostedZoneId=zone_id)["ResourceRecordSets"]
            if r["Type"] not in ("NS", "SOA")
        ]
        if others:
            route53.change_resource_record_sets(
                HostedZoneId=zone_id,
                ChangeBatch={
                    "Changes": [{"Action": "DELETE", "ResourceRecordSet": r} for r in others]
                },
            )
        route53.delete_hosted_zone(Id=zone_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchHostedZone":
            raise


def _retire_stack(cfn, stack_name):
    """Delete the stack and block until it reports DELETE_COMPLETE; raise on any other end state."""
    cfn.delete_stack(StackName=stack_name)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack_name, WaiterConfig={"Delay": 2, "MaxAttempts": 450}
    )


def _certificate_terminal_resource(cfn, stack_name, *, budget_s):
    """``(physical_id, status, reason)`` once the Certificate resource leaves CREATE_IN_PROGRESS."""

    def peek():
        resp = cfn.describe_stack_resources(StackName=stack_name, LogicalResourceId="Certificate")
        resources = resp["StackResources"]
        if not resources or resources[0]["ResourceStatus"] == "CREATE_IN_PROGRESS":
            return None
        r = resources[0]
        return r.get("PhysicalResourceId"), r["ResourceStatus"], r.get("ResourceStatusReason")

    return _until(
        peek,
        lambda v: v is not None,
        budget_s=budget_s,
        interval_s=3.0,
        what="the Certificate resource leaving CREATE_IN_PROGRESS",
    )


def _certificate_physical_id(cfn, stack_name, *, budget_s):
    """``(physical_id, status, reason)`` once the Certificate resource reports a physical id."""

    def peek():
        resp = cfn.describe_stack_resources(StackName=stack_name, LogicalResourceId="Certificate")
        for r in resp["StackResources"]:
            if r.get("PhysicalResourceId"):
                return r["PhysicalResourceId"], r["ResourceStatus"], r.get("ResourceStatusReason")
        return None

    return _until(
        peek,
        lambda v: v is not None,
        budget_s=budget_s,
        interval_s=3.0,
        what="the Certificate resource reporting a physical id",
    )


def _handler_failure_parts(reason):
    """``(quoted-message, handler-error-code)`` of a resource handler's ResourceStatusReason,
    with the per-invocation RequestToken stripped out structurally."""
    prefix, _, tail = (reason or "").partition(" (RequestToken: ")
    _, _, coded = tail.partition(", HandlerErrorCode: ")
    return prefix, coded.rstrip(")")


def _certificate_template(domain, zone_id, validation_method):
    return f"""AWSTemplateFormatVersion: '2010-09-09'
Resources:
  Certificate:
    Type: AWS::CertificateManager::Certificate
    Properties:
      DomainName: {domain}
      ValidationMethod: {validation_method}
      DomainValidationOptions:
        - DomainName: {domain}
          HostedZoneId: {zone_id}
"""


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Certificate naming a HostedZoneId with ValidationMethod EMAIL ends CREATE_FAILED with AWS's
    exact handler reason; the same zone and domain with DNS mints a PENDING_VALIDATION certificate.
    """
    route53 = ctx.client("route53")
    cfn = ctx.client("cloudformation")
    acm = ctx.client("acm")

    # real-data: ACM answers ADDITIONAL_VERIFICATION_REQUIRED for every IANA documentation TLD,
    # so no reserved test domain reaches the Certificate resource's own validation-method check;
    # this generated label under a generic TLD is unique per run and resolves nowhere.
    domain = f"{ctx.unique_name('sim2realacmev')}.com".lower()

    zone = route53.create_hosted_zone(
        Name=domain,
        CallerReference=ctx.unique_name("sim2real-acmev-ref-"),
        HostedZoneConfig={"Comment": "sim2real", "PrivateZone": False},
    )
    zone_id = zone["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(lambda zid=zone_id: _retire_zone(route53, zid))

    email_stack = ctx.unique_name("sim2real-acmev-email-")
    cfn.create_stack(
        StackName=email_stack,
        TemplateBody=_certificate_template(domain, zone_id, "EMAIL"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        # Kept from rolling back so the failed Certificate row stays CREATE_FAILED to be read.
        DisableRollback=True,
    )
    ctx.on_cleanup(lambda sn=email_stack: _retire_stack(cfn, sn))

    email_cert_arn, email_status, email_reason = _certificate_terminal_resource(
        cfn, email_stack, budget_s=90.0
    )
    assert email_status == "CREATE_FAILED", (
        f"a HostedZoneId paired with ValidationMethod EMAIL must be refused; got "
        f"ResourceStatus={email_status!r} reason={email_reason!r}"
    )
    assert not email_cert_arn, (
        f"a refused Certificate resource must never reach ACM and mint a certificate; got "
        f"PhysicalResourceId={email_cert_arn!r}"
    )
    message, handler_error_code = _handler_failure_parts(email_reason)
    assert message == 'Resource handler returned message: "HostedZoneId cannot be used with Email validation"', (
        f"unexpected handler message for the EMAIL+HostedZoneId combination: {message!r}"
    )
    assert handler_error_code == "InvalidRequest", (
        f"expected HandlerErrorCode='InvalidRequest', got {handler_error_code!r}"
    )

    dns_stack = ctx.unique_name("sim2real-acmev-dns-")
    cfn.create_stack(
        StackName=dns_stack,
        TemplateBody=_certificate_template(domain, zone_id, "DNS"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda sn=dns_stack: _retire_stack(cfn, sn))

    dns_cert_arn, dns_status, dns_reason = _certificate_physical_id(cfn, dns_stack, budget_s=90.0)
    assert dns_status != "CREATE_FAILED", (
        f"the identical zone and domain with ValidationMethod DNS must not fail; got "
        f"ResourceStatus={dns_status!r} reason={dns_reason!r}"
    )
    detail = _until(
        lambda: acm.describe_certificate(CertificateArn=dns_cert_arn)["Certificate"],
        lambda c: bool(c.get("DomainValidationOptions")),
        budget_s=60.0,
        interval_s=3.0,
        what="the DNS certificate listing its domain validation options",
    )
    assert detail["DomainName"] == domain, f"minted certificate names {detail['DomainName']!r}"
    assert detail["Status"] == "PENDING_VALIDATION", (
        f"an unvalidated DNS certificate must be PENDING_VALIDATION; got {detail['Status']!r}"
    )
    methods = [(o["DomainName"], o.get("ValidationMethod")) for o in detail["DomainValidationOptions"]]
    assert methods == [(domain, "DNS")], f"expected one DNS validation option for {domain!r}; got {methods!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
