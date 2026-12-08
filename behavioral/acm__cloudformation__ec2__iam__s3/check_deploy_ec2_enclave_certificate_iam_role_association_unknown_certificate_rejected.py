"""deploy-ec2-enclave-certificate-iam-role-association-unknown-certificate-rejected."""
from __future__ import annotations

import datetime
import json
import re
import time
import uuid

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "deploy-ec2-enclave-certificate-iam-role-association-unknown-certificate-rejected"
GROUP = "deploy"
SERVICES = ["acm", "cloudformation", "ec2", "iam", "s3"]

# ---- CloudFormation helpers ----


_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})


_DELETE_BUDGET_S = 600.0  # per stack


_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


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


# ---- Check-specific: the template, then run(). ----

_REJECTED = (
    "CertificateArnNotFound (Service: Ec2, Status Code: 400, Request ID: <id>) "
    "(SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _imported_certificate(acm, ctx, tag_value):
    """Import a half-day RSA-2048 self-signed certificate; return its ARN and PEM.

    The certificate's delete is registered as soon as ACM returns the ARN.
    """
    host = "twin.sim2real.example.com"
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=12))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    arn = acm.import_certificate(
        Certificate=cert.public_bytes(serialization.Encoding.PEM),
        PrivateKey=key.private_bytes(serialization.Encoding.PEM,
                                     serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()),
        Tags=[{"Key": "sim2real", "Value": tag_value}],
    )["CertificateArn"]

    def drop():
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(drop)
    return arn, cert.public_bytes(serialization.Encoding.PEM)


def _stack_body(role_name, certificate_arn):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Role": {"Type": "AWS::IAM::Role", "Properties": {
                "RoleName": role_name,
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow",
                    "Principal": {"AWS": {
                        "Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
                    "Action": "sts:AssumeRole"}]},
            }},
            "Binding": {"Type": "AWS::EC2::EnclaveCertificateIamRoleAssociation", "Properties": {
                "CertificateArn": certificate_arn,
                "RoleArn": {"Fn::GetAtt": ["Role", "Arn"]},
            }},
            "BundleRead": {"Type": "AWS::IAM::RolePolicy", "Properties": {
                "RoleName": {"Ref": "Role"},
                "PolicyName": "get-bundle-object",
                "PolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Action": "s3:GetObject",
                    "Resource": {"Fn::Sub": "arn:${AWS::Partition}:s3:::"
                                            "${Binding.CertificateS3BucketName}/"
                                            "${Binding.CertificateS3ObjectKey}"}}]},
            }},
        },
        "Outputs": {
            "RoleArn": {"Value": {"Fn::GetAtt": ["Role", "Arn"]}},
            "BundleBucket": {"Value": {"Fn::GetAtt": ["Binding", "CertificateS3BucketName"]}},
            "BundleKey": {"Value": {"Fn::GetAtt": ["Binding", "CertificateS3ObjectKey"]}},
        },
    })


def _bundle_as(ctx, sts, role_arn, bucket, key):
    """GetObject ``bucket``/``key`` under a session of ``role_arn``.

    Only AccessDenied is retried, a bounded number of times, while the new grant propagates.
    """
    pause = 2.0
    for attempt in range(1, 11):
        session = sts.assume_role(RoleArn=role_arn, RoleSessionName="bundle-control")
        keys = session["Credentials"]
        s3 = ctx.client("s3", creds={"aws_access_key_id": keys["AccessKeyId"],
                                     "aws_secret_access_key": keys["SecretAccessKey"],
                                     "aws_session_token": keys["SessionToken"]})
        try:
            return s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 10:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError("retry loop fell through")


def _create_failures(cf, stack_id):
    """``(logical id, reason)`` of every CREATE_FAILED row, for a control that did not deploy."""
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
            for e in stack_events(cf, stack_id) if e["ResourceStatus"] == "CREATE_FAILED"]


def _roles_of(ec2, certificate_arn):
    return [r["AssociatedRoleArn"] for r in ec2.get_associated_enclave_certificate_iam_roles(
        CertificateArn=certificate_arn).get("AssociatedRoles", [])]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An enclave certificate association naming a certificate ACM never issued is refused.

    EC2 refuses the unknown ARN and the stack's role is rolled back, while the same template naming
    an imported certificate deploys, EC2 lists its role and that role reads the bundle from S3.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    acm = ctx.client("acm")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    good_role = ctx.unique_name("sim2real-cfnenc-ok-")
    bad_role = ctx.unique_name("sim2real-cfnenc-bad-")
    good_stack = ctx.unique_name("sim2real-cfnenc-okstack-")

    real_cert, real_pem = _imported_certificate(acm, ctx, good_stack)
    good_id = create_stack(ctx, cf, good_stack, _stack_body(good_role, real_cert),
                           Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {_create_failures(cf, good_id)!r}"
    )
    good_out = stack_outputs(cf, good_id)
    good_arn = good_out["RoleArn"]
    listed = until(lambda: _roles_of(ec2, real_cert), bool)
    assert listed == [good_arn], f"control certificate lists {len(listed)} roles, not its one"
    raw = _bundle_as(ctx, sts, good_arn, good_out["BundleBucket"], good_out["BundleKey"])
    pem = json.loads(raw).get("certificate", "")
    assert x509.load_pem_x509_certificate(pem.encode()) == x509.load_pem_x509_certificate(
        real_pem), "the control role's S3 bundle does not hold the imported certificate"

    # The one broken property: a well-formed ARN in this account and Region naming no certificate.
    partition = good_id.split(":")[1]
    missing_id = str(uuid.uuid4())
    missing_cert = f"arn:{partition}:acm:{ctx.region}:{ctx.account}:certificate/{missing_id}"
    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnenc-badstack-"),
                          _stack_body(bad_role, missing_cert),
                          Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"rejected stack ended {status!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Binding")
    got = handler_reason(reason, ctx.account, missing_id, bad_role)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"

    # Absent at EC2 and in IAM: nothing lists the unknown ARN, and the rolled-back role is gone.
    orphan = _roles_of(ec2, missing_cert)
    assert orphan == [], f"EC2 lists {len(orphan)} roles for the unknown certificate"
    role_gone = ("NoSuchEntity", f"The role with name {bad_role} cannot be found.")
    expect_error(lambda: iam.get_role(RoleName=bad_role), *role_gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
