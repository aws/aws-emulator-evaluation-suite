"""deploy-ec2-enclave-certificate-iam-role-association-bundle-readable-by-role-then-removed."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "deploy-ec2-enclave-certificate-iam-role-association-bundle-readable-by-role-then-removed"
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

_BUCKET_NAME = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_KMS_KEY_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _self_signed(common_name):
    """A one-day RSA-2048 self-signed certificate and its key, both PEM bytes."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=10))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(common_name)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return cert.public_bytes(serialization.Encoding.PEM), key_pem


def _delete_certificate(acm, arn):
    """Delete the imported certificate; only its own not-found answer means it is already gone."""
    try:
        acm.delete_certificate(CertificateArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _template(role_name, certificate_arn, with_association=True):
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
            "Action": "sts:AssumeRole",
        }],
    }
    read_bundle = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": {"Fn::Sub": (
                "arn:${AWS::Partition}:s3:::${Assoc.CertificateS3BucketName}"
                "/${Assoc.CertificateS3ObjectKey}"
            )},
        }],
    }
    resources = {"EnclaveRole": {"Type": "AWS::IAM::Role", "Properties": {
        "RoleName": role_name,
        "AssumeRolePolicyDocument": trust,
    }}}
    outputs = {"RoleArn": {"Value": {"Fn::GetAtt": ["EnclaveRole", "Arn"]}}}
    if with_association:
        resources["Assoc"] = {
            "Type": "AWS::EC2::EnclaveCertificateIamRoleAssociation",
            "Properties": {"CertificateArn": certificate_arn,
                           "RoleArn": {"Fn::GetAtt": ["EnclaveRole", "Arn"]}},
        }
        resources["ReadBundle"] = {"Type": "AWS::IAM::RolePolicy", "Properties": {
            "RoleName": {"Ref": "EnclaveRole"},
            "PolicyName": "read-enclave-bundle",
            "PolicyDocument": read_bundle,
        }}
        outputs.update({
            "AssocRef": {"Value": {"Ref": "Assoc"}},
            "Bucket": {"Value": {"Fn::GetAtt": ["Assoc", "CertificateS3BucketName"]}},
            "ObjectKey": {"Value": {"Fn::GetAtt": ["Assoc", "CertificateS3ObjectKey"]}},
            "KmsKeyId": {"Value": {"Fn::GetAtt": ["Assoc", "EncryptionKmsKeyId"]}},
        })
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Resources": resources, "Outputs": outputs})


def _associated(ec2, certificate_arn):
    return ec2.get_associated_enclave_certificate_iam_roles(
        CertificateArn=certificate_arn
    ).get("AssociatedRoles", [])


def _read_as_role(ctx, sts, role_arn, bucket, key):
    """Assume ``role_arn`` and GetObject the bundle; AccessDenied waits out IAM propagation."""
    delay = 2.0
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="enclave-bundle")["Credentials"]
            s3 = ctx.client("s3", creds={"aws_access_key_id": c["AccessKeyId"],
                                         "aws_secret_access_key": c["SecretAccessKey"],
                                         "aws_session_token": c["SessionToken"]})
            return s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:data",
      "dp:api")
def run(ctx) -> None:
    """A stack's enclave certificate association lets its role read the certificate bundle in S3.

    EC2 lists the stack's role with the GetAtt bucket, key and KMS key, and the role reads the
    imported certificate from S3; dropping the association empties the list but keeps the role.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    acm = ctx.client("acm")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    stack = ctx.unique_name("sim2real-cfnenclave-")
    role_name = ctx.unique_name("sim2real-cfnenclave-role-")

    cert_pem, key_pem = _self_signed("enclave.sim2real.example.com")
    cert_arn = acm.import_certificate(
        Certificate=cert_pem, PrivateKey=key_pem, Tags=[{"Key": "sim2real", "Value": stack}],
    )["CertificateArn"]
    ctx.on_cleanup(lambda arn=cert_arn: _delete_certificate(acm, arn))
    assert _associated(ec2, cert_arn) == [], "a freshly imported certificate already has roles"
    partition = cert_arn.split(":")[1]
    cert_shape = re.compile(
        rf"^arn:{re.escape(partition)}:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
    )
    assert cert_shape.match(cert_arn), (
        f"imported certificate ARN of length {len(cert_arn)} is not an ACM certificate ARN"
    )

    stack_id = create_stack(ctx, cf, stack, _template(role_name, cert_arn),
                            Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    assert _BUCKET_NAME.match(out["Bucket"]), (
        f"GetAtt CertificateS3BucketName of length {len(out['Bucket'])} is not an S3 bucket name"
    )
    assert _KMS_KEY_ID.match(out["KmsKeyId"]), (
        f"GetAtt EncryptionKmsKeyId of length {len(out['KmsKeyId'])} (ARN form: "
        f"{out['KmsKeyId'].startswith('arn:')}) is not a KMS key id"
    )
    role_arn = f"arn:{partition}:iam::{ctx.account}:role/{role_name}"
    assert out["RoleArn"] == role_arn, f"role GetAtt Arn {out['RoleArn']!r} != {role_arn!r}"
    assert out["AssocRef"] == f"{cert_arn}|{role_arn}", (
        f"association Ref has shape {out['AssocRef'].count('|')} '|' and length "
        f"{len(out['AssocRef'])}, not certificate ARN|role ARN"
    )

    # The association, read through EC2 by certificate, names only the stack's role.
    roles = until(lambda: _associated(ec2, cert_arn), bool)
    want = [{
        "AssociatedRoleArn": role_arn,
        "CertificateS3BucketName": out["Bucket"],
        "CertificateS3ObjectKey": f"{role_arn}/{cert_arn}",
        "EncryptionKmsKeyId": out["KmsKeyId"],
    }]
    assert roles == want, f"EC2 lists {roles!r}, expected {want!r}"
    role_shape = rf"^arn:{re.escape(partition)}:iam::{ctx.account}:role/{re.escape(role_name)}$"
    assert re.match(role_shape, roles[0]["AssociatedRoleArn"]), (
        "EC2's AssociatedRoleArn is not the IAM role ARN of the stack's role"
    )
    assert out["ObjectKey"] == want[0]["CertificateS3ObjectKey"], (
        f"GetAtt CertificateS3ObjectKey {out['ObjectKey']!r} is not role ARN/certificate ARN"
    )

    # The association's use: the role it names reads the certificate bundle from that S3 object.
    body = _read_as_role(ctx, sts, role_arn, out["Bucket"], out["ObjectKey"])
    bundle = json.loads(body)
    assert isinstance(bundle, dict) and "certificate" in bundle, (
        f"bundle keys {sorted(bundle) if isinstance(bundle, dict) else type(bundle)!r}"
    )
    got_cert = x509.load_pem_x509_certificate(bundle["certificate"].encode())
    assert got_cert == x509.load_pem_x509_certificate(cert_pem), (
        f"bundle certificate subject {got_cert.subject.rfc4514_string()!r} is not the imported one"
    )

    # Child first: an update dropping only the association (and the policy built from it) empties
    # the certificate's role list while the same role still answers in IAM.
    role_id = iam.get_role(RoleName=role_name)["Role"]["RoleId"]
    cf.update_stack(StackName=stack_id, TemplateBody=_template(role_name, cert_arn, False),
                    Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"association-dropping update ended {status!r}"
    remaining = until(lambda: _associated(ec2, cert_arn), lambda r: r == [])
    assert remaining == [], f"after dropping the association EC2 still lists {remaining!r}"
    kept = iam.get_role(RoleName=role_name)["Role"]
    assert kept["RoleId"] == role_id, "the update replaced the role, not only the association"
    assert kept["Arn"] == role_arn, f"the role's ARN became {kept['Arn']!r}, not {role_arn!r}"

    delete_stack(cf, stack_id)
    after = until(lambda: _associated(ec2, cert_arn), lambda r: r == [])
    assert after == [], f"after the stack is deleted EC2 lists {after!r} for the certificate"
    until_raises(lambda: iam.get_role(RoleName=role_name))
    role_gone = ("NoSuchEntity", f"The role with name {role_name} cannot be found.")
    expect_error(lambda: iam.get_role(RoleName=role_name), *role_gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
