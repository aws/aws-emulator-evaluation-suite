"""deploy-listener-certificate-listener-arn-change-moves-certificate-to-new-listener."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "deploy-listener-certificate-listener-arn-change-moves-certificate-to-new-listener"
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


# ---- Check-specific ----

_LISTENER_GONE = ("ListenerNotFound", "One or more listeners not found")


def _pem_pair(common_name: str) -> tuple[bytes, bytes]:
    """A self-signed RSA server certificate for ``common_name`` and its key, both PEM."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(hours=1))
            .not_valid_after(now + datetime.timedelta(days=7))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(common_name)]), False)
            .sign(key, hashes.SHA256()))
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    return cert.public_bytes(serialization.Encoding.PEM), key_pem


def _drop_certificate(acm, arn: str) -> None:
    """Delete an imported certificate, waiting out ELB's release of it; a final refusal raises."""
    for attempt in range(10):
        try:
            acm.delete_certificate(CertificateArn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 20))


def _imported(ctx, acm, common_name: str, tag_value: str) -> str:
    cert_pem, key_pem = _pem_pair(common_name)
    arn = acm.import_certificate(Certificate=cert_pem, PrivateKey=key_pem,
                                 Tags=[{"Key": "sim2real", "Value": tag_value}])["CertificateArn"]
    ctx.on_cleanup(lambda a=arn: _drop_certificate(acm, a))
    return arn


def _template(tag_value: str, holder: str) -> str:
    """An internal ALB with HTTPS listeners Primary and Secondary; Extra attaches to ``holder``."""
    t = [{"Key": "sim2real", "Value": tag_value}]
    reply = [{"Type": "fixed-response", "FixedResponseConfig": {
        "StatusCode": "200", "ContentType": "text/plain", "MessageBody": "tls"}}]

    def https(port):
        return {"Type": "AWS::ElasticLoadBalancingV2::Listener", "Properties": {
            "LoadBalancerArn": {"Ref": "Lb"}, "Port": port, "Protocol": "HTTPS",
            "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-2021-06",
            "Certificates": [{"CertificateArn": {"Ref": "MainCert"}}], "DefaultActions": reply}}

    resources = {
        "Space": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.75.0.0/16", "Tags": t}},
        "SpaceA": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Space"}, "CidrBlock": "10.75.4.0/24",
            "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}, "Tags": t}},
        "SpaceB": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Space"}, "CidrBlock": "10.75.5.0/24",
            "AvailabilityZone": {"Fn::Select": [1, {"Fn::GetAZs": ""}]}, "Tags": t}},
        "Wall": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
            "GroupDescription": "sim2real tls balancer, no ingress", "VpcId": {"Ref": "Space"},
            "Tags": t}},
        "Lb": {"Type": "AWS::ElasticLoadBalancingV2::LoadBalancer", "Properties": {
            "Type": "application", "Scheme": "internal",
            "Subnets": [{"Ref": "SpaceA"}, {"Ref": "SpaceB"}], "SecurityGroups": [{"Ref": "Wall"}],
            "Tags": t}},
        "Primary": https(443),
        "Secondary": https(8443),
        "Extra": {"Type": "AWS::ElasticLoadBalancingV2::ListenerCertificate", "Properties": {
            "ListenerArn": {"Ref": holder},
            "Certificates": [{"CertificateArn": {"Ref": "ExtraCert"}}]}},
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"MainCert": {"Type": "String"}, "ExtraCert": {"Type": "String"}},
        "Resources": resources,
        "Outputs": {"LbRef": {"Value": {"Ref": "Lb"}},
                    "PrimaryRef": {"Value": {"Ref": "Primary"}},
                    "SecondaryRef": {"Value": {"Ref": "Secondary"}},
                    "ExtraRef": {"Value": {"Ref": "Extra"}}},
    })


def _certs(elbv2, listener_arn: str) -> dict:
    """{CertificateArn: IsDefault} that DescribeListenerCertificates lists for the listener."""
    return {c["CertificateArn"]: c["IsDefault"] for c in paginate(
        elbv2, "describe_listener_certificates", "Certificates", ListenerArn=listener_arn)}


def _ports(elbv2, lb_arn: str) -> dict:
    return {x["ListenerArn"]: x["Port"] for x in paginate(
        elbv2, "describe_listeners", "Listeners", LoadBalancerArn=lb_arn)}


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing a ListenerCertificate's create-only ListenerArn replaces the attachment.

    The certificate leaves the first HTTPS listener and joins the second under a new physical id,
    while both listeners and their default certificate stay as they were.
    """
    cf = ctx.client("cloudformation")
    elbv2 = ctx.client("elbv2")
    acm = ctx.client("acm")
    stack = ctx.unique_name("sim2real-xsvc-lcmove-")
    main_cert = _imported(ctx, acm, "main.listener.example.com", stack)
    extra_cert = _imported(ctx, acm, "extra.listener.example.com", stack)
    params = [{"ParameterKey": "MainCert", "ParameterValue": main_cert},
              {"ParameterKey": "ExtraCert", "ParameterValue": extra_cert}]

    stack_id = create_stack(ctx, cf, stack, _template(stack, "Primary"), Parameters=params)
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    primary, secondary = out["PrimaryRef"], out["SecondaryRef"]
    ports = _ports(elbv2, out["LbRef"])
    assert ports == {primary: 443, secondary: 8443}, f"balancer listeners {ports!r}"
    got = until(lambda: (_certs(elbv2, primary), _certs(elbv2, secondary)),
                lambda r: extra_cert in r[0])
    assert got == ({main_cert: True, extra_cert: False}, {main_cert: True}), (
        f"(primary, secondary) certificates after create: {got!r}"
    )
    first_id = out["ExtraRef"]

    cf.update_stack(StackName=stack_id, TemplateBody=_template(stack, "Secondary"),
                    Parameters=params)
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", (
        f"ListenerArn update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    second_id = stack_outputs(cf, stack_id)["ExtraRef"]
    assert second_id != first_id, f"the moved attachment kept its physical id {first_id!r}"
    rows = [(e["ResourceStatus"], e.get("PhysicalResourceId"))
            for e in stack_events(cf, stack_id) if e["LogicalResourceId"] == "Extra"]
    assert ("DELETE_COMPLETE", first_id) in rows, (
        f"the replaced attachment was never deleted; Extra events {rows!r}"
    )
    got = until(lambda: (_certs(elbv2, primary), _certs(elbv2, secondary)),
                lambda r: extra_cert not in r[0] and extra_cert in r[1])
    assert got == ({main_cert: True}, {main_cert: True, extra_cert: False}), (
        f"(primary, secondary) certificates after the move: {got!r}"
    )
    ports = _ports(elbv2, out["LbRef"])
    assert ports == {primary: 443, secondary: 8443}, f"listeners after the move {ports!r}"

    delete_stack(cf, stack_id)
    expect_error(lambda: elbv2.describe_listener_certificates(ListenerArn=secondary),
                 *_LISTENER_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
