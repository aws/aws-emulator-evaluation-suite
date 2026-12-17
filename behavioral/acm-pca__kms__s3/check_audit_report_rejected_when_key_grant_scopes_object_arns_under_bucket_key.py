"""audit-report-rejected-when-key-grant-scopes-object-arns-under-bucket-key."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "audit-report-rejected-when-key-grant-scopes-object-arns-under-bucket-key"
GROUP = "audit-report"
SERVICES = ["acm-pca", "kms", "s3"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_REPORT_ID = r"[a-z0-9]{8}-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{12}"
_BUCKET_REFUSAL = (
    "ValidationException",
    "Permission error with your S3 bucket. Check that your bucket policy, encryption settings, "
    "S3 Block Public Access settings, and global account permissions are configured correctly. "
    "For more information, check the service documentation.",
)


def _gone_on(undo, *missing: str):
    """Cleanup wrapper: ``undo()`` may only fail with one of the ``missing`` codes."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_it


def _until(read, ok, label: str, limit_s: float):
    """Re-read every 2 s until ``ok(value)``; raises with the last value after ``limit_s``."""
    stop = time.monotonic() + limit_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= stop:
            raise AssertionError(f"{label}: still {value!r} after {limit_s}s")
        time.sleep(2)


def _purge_bucket(s3, name: str) -> None:
    """Remove every object of the check's bucket, then the bucket itself."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=name, Key=item["Key"])
    s3.delete_bucket(Bucket=name)


def _retire_ca(pca, arn: str) -> None:
    """Disable the CA when it is active, then delete it with the shortest restore window."""
    state = pca.describe_certificate_authority(CertificateAuthorityArn=arn)[
        "CertificateAuthority"]["Status"]
    if state == "DELETED":
        return
    if state == "ACTIVE":
        pca.update_certificate_authority(CertificateAuthorityArn=arn, Status="DISABLED")
    pca.delete_certificate_authority(CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7)


def _sign(pca, ca: str, csr: bytes, template: str, days: int) -> tuple[str, str]:
    """IssueCertificate and wait until it is retrievable; returns (ARN, PEM)."""
    cert_arn = pca.issue_certificate(
        CertificateAuthorityArn=ca, Csr=csr, SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=template, Validity={"Type": "DAYS", "Value": days},
    )["CertificateArn"]
    pca.get_waiter("certificate_issued").wait(
        CertificateAuthorityArn=ca, CertificateArn=cert_arn,
        WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    pem = pca.get_certificate(CertificateAuthorityArn=ca, CertificateArn=cert_arn)["Certificate"]
    return cert_arn, pem


def _report_refusal(pca, ca: str, bucket: str, limit_s: float) -> tuple[str, str]:
    """(code, message) refusing an audit report; an accepted one is waited out, then fails."""
    try:
        answer = pca.create_certificate_authority_audit_report(
            CertificateAuthorityArn=ca, S3BucketName=bucket, AuditReportResponseFormat="JSON")
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ended = _until(lambda: pca.describe_certificate_authority_audit_report(
        CertificateAuthorityArn=ca, AuditReportId=answer["AuditReportId"]),
        lambda r: r["AuditReportStatus"] != "CREATING", "audit report status", limit_s)
    raise AssertionError(f"the report was accepted and ended {ended['AuditReportStatus']!r}")


def _with_private_ca_use(policy_text: str, context_arns: list[str]) -> str:
    """The key policy with one Private CA statement, scoped to the given S3 encryption contexts."""
    policy = json.loads(policy_text)
    policy["Statement"] = [st for st in policy["Statement"] if st.get("Sid") != "PrivateCaUse"]
    policy["Statement"].append({
        "Sid": "PrivateCaUse", "Effect": "Allow",
        "Principal": {"Service": "acm-pca.amazonaws.com"},
        "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": "*",
        "Condition": {"StringLike": {"kms:EncryptionContext:aws:s3:arn": context_arns}},
    })
    return json.dumps(policy)


def _private_ca_scope(kms, key_id: str) -> list[str]:
    """The encryption contexts the key policy's Private CA statement currently allows."""
    policy = json.loads(kms.get_key_policy(KeyId=key_id, PolicyName="default")["Policy"])
    found = [st for st in policy["Statement"] if st.get("Sid") == "PrivateCaUse"]
    assert len(found) == 1, f"{len(found)} Private CA statement(s) in the key policy"
    scope = found[0]["Condition"]["StringLike"]["kms:EncryptionContext:aws:s3:arn"]
    # KMS reads a one-value condition back as a bare string
    return [scope] if isinstance(scope, str) else scope


def _schedule_key_removal(kms, key_id: str) -> None:
    """Schedule the check's key for deletion; an already pending key is confirmed by a read."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            raise


def _leaf_csr(common_name: str) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    request = x509.CertificateSigningRequestBuilder().subject_name(name).sign(key, hashes.SHA256())
    return request.public_bytes(serialization.Encoding.PEM)


def _write_grant(partition: str, bucket: str, account: str, ca: str) -> str:
    """Bucket policy letting the Private CA service, on behalf of this CA only, write reports."""
    scope = {"StringEquals": {"aws:SourceAccount": account, "aws:SourceArn": ca}}
    principal = {"Service": "acm-pca.amazonaws.com"}
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "ReportBucketRead", "Effect": "Allow", "Principal": principal,
             "Action": ["s3:GetBucketAcl", "s3:GetBucketLocation"],
             "Resource": f"arn:{partition}:s3:::{bucket}", "Condition": scope},
            {"Sid": "ReportObjectWrite", "Effect": "Allow", "Principal": principal,
             "Action": ["s3:PutObject", "s3:PutObjectAcl"],
             "Resource": f"arn:{partition}:s3:::{bucket}/*", "Condition": scope},
        ],
    })


def _sse_kms_bucket(ctx, s3, name: str, key_arn: str, bucket_key: bool) -> None:
    """Create the check's bucket defaulting to SSE-KMS under ``key_arn``, Bucket Key as given."""
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_gone_on(lambda: _purge_bucket(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_encryption(Bucket=name, ServerSideEncryptionConfiguration={"Rules": [{
        "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": key_arn},
        "BucketKeyEnabled": bucket_key}]})
    rule = s3.get_bucket_encryption(Bucket=name)["ServerSideEncryptionConfiguration"]["Rules"][0]
    assert rule["ApplyServerSideEncryptionByDefault"].get("KMSMasterKeyID") == key_arn, (
        "the bucket's default encryption does not name the check's key")
    assert bool(rule.get("BucketKeyEnabled", False)) is bucket_key, f"the bucket reads back {rule!r}"


def _active_root(ctx, pca, partition: str, label: str) -> str:
    """Create a root CA, check its ARN's shape, self-sign it and wait until it is ACTIVE."""
    ca = pca.create_certificate_authority(
        CertificateAuthorityType="ROOT",
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048", "SigningAlgorithm": "SHA256WITHRSA",
            "Subject": {"CommonName": f"{ctx.unique_name(label).lower()}.example.com"},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(_gone_on(lambda: _retire_ca(pca, ca), "ResourceNotFoundException"))
    expected = (rf"arn:{partition}:acm-pca:{re.escape(ctx.region)}:{ctx.account}"
                rf":certificate-authority/{_UUID}")
    assert re.fullmatch(expected, ca), "CreateCertificateAuthority returned an ARN of another shape"
    pca.get_waiter("certificate_authority_csr_created").wait(
        CertificateAuthorityArn=ca, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    own_csr = pca.get_certificate_authority_csr(CertificateAuthorityArn=ca)["Csr"].encode()
    _, root_pem = _sign(pca, ca, own_csr, f"arn:{partition}:acm-pca:::template/RootCACertificate/V1", 60)
    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=ca, Certificate=root_pem.encode())
    _until(lambda: pca.describe_certificate_authority(CertificateAuthorityArn=ca)[
        "CertificateAuthority"]["Status"], lambda s: s == "ACTIVE", "CA status", 120)
    return ca


def _leaf(pca, partition: str, ca: str, common_name: str) -> str:
    """Issue an end-entity certificate for ``common_name``; returns its shape-checked ARN."""
    arn, _ = _sign(pca, ca, _leaf_csr(common_name),
                   f"arn:{partition}:acm-pca:::template/EndEntityCertificate/V1", 3)
    assert re.fullmatch(rf"{re.escape(ca)}/certificate/[0-9a-f]{{32}}", arn), (
        "IssueCertificate returned a certificate ARN of another shape")
    return arn


def _stored_report(ctx, pca, ca: str, bucket: str) -> str:
    """Create an audit report into ``bucket``, wait for SUCCESS and return its checked S3 key."""
    created = None
    for attempt in range(8):
        try:
            created = pca.create_certificate_authority_audit_report(
                CertificateAuthorityArn=ca, S3BucketName=bucket, AuditReportResponseFormat="JSON")
            break
        except ClientError as exc:
            # a new key or bucket policy takes a few seconds before the service's write passes
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    assert created is not None, "CreateCertificateAuthorityAuditReport never answered"
    report_id = created["AuditReportId"]
    assert re.fullmatch(_REPORT_ID, report_id), "AuditReportId does not match the model's pattern"
    assert created["S3Key"] == f"audit-report/{ca.rsplit('/', 1)[-1]}/{report_id}.json", (
        f"S3Key {created['S3Key']!r} is not audit-report/<CA id>/<report id>.json")
    left = ctx.time_left()
    cap = 600.0 if left is None else max(5.0, min(600.0, left - 90.0))
    done = _until(lambda: pca.describe_certificate_authority_audit_report(
        CertificateAuthorityArn=ca, AuditReportId=report_id),
        lambda r: r["AuditReportStatus"] != "CREATING", "audit report status", cap)
    assert done["AuditReportStatus"] == "SUCCESS", f"the report ended {done['AuditReportStatus']!r}"
    return created["S3Key"]


def _report_rows(s3, bucket: str, key: str, key_arn: str, bucket_key: bool) -> list[dict]:
    """Read the stored report back: SSE-KMS under ``key_arn``, Bucket Key as given; its rows."""
    stored = s3.head_object(Bucket=bucket, Key=key)
    assert stored.get("ServerSideEncryption") == "aws:kms", (
        f"the report is stored with {stored.get('ServerSideEncryption')!r}")
    assert stored.get("SSEKMSKeyId") == key_arn, "the report is encrypted under another key"
    assert bool(stored.get("BucketKeyEnabled", False)) is bucket_key, (
        f"the report reads BucketKeyEnabled {stored.get('BucketKeyEnabled')!r}")
    fetched = s3.get_object(Bucket=bucket, Key=key)
    assert fetched.get("SSEKMSKeyId") == key_arn, "GetObject names another key than HeadObject"
    return json.loads(fetched["Body"].read())


def _one_row(rows: list[dict], cert_arn: str, common_name: str) -> None:
    mine = [r for r in rows if r.get("certificateArn") == cert_arn]
    assert len(mine) == 1, f"{len(mine)} row(s) of {len(rows)} name the issued certificate"
    assert f"CN={common_name}" in mine[0]["subject"].split(","), f"row subject is {mine[0]['subject']!r}"


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """With an S3 Bucket Key on, a key grant scoped to object ARNs refuses the audit report with
    ValidationException, while the same grant serves a bucket without one; scoped to the bucket
    ARN, the report is stored under the Bucket Key.

    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/PcaAuditReport.html
    """
    pca = ctx.client("acm-pca")
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    bucket = ctx.unique_name("sim2real-xsvc-pcabkey-").lower()
    twin = ctx.unique_name("sim2real-xsvc-pcanobkey-").lower()
    leaf_cn = f"{ctx.unique_name('bkeyleaf').lower()}.example.com"
    twin_cn = f"{ctx.unique_name('nobkeyleaf').lower()}.example.com"

    key = kms.create_key(
        Description=f"sim2real {CHECK}", KeyUsage="ENCRYPT_DECRYPT",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    # registered first, so it runs after every bucket that uses the key is gone
    ctx.on_cleanup(_gone_on(lambda: _schedule_key_removal(kms, key["KeyId"]), "NotFoundException"))
    partition = key["Arn"].split(":")[1]

    _sse_kms_bucket(ctx, s3, bucket, key["Arn"], True)
    _sse_kms_bucket(ctx, s3, twin, key["Arn"], False)
    # the statement the guide gives for a bucket without a Bucket Key: object ARNs only
    object_scope = [f"arn:{partition}:s3:::{name}/{suffix}" for name in (bucket, twin) for suffix in (
        "acm-pca-permission-test-key", "acm-pca-permission-test-key-private", "audit-report/*")]
    kms.put_key_policy(KeyId=key["KeyId"], PolicyName="default", Policy=_with_private_ca_use(
        kms.get_key_policy(KeyId=key["KeyId"], PolicyName="default")["Policy"], object_scope))

    ca = _active_root(ctx, pca, partition, "bkeyroot")
    s3.put_bucket_policy(Bucket=bucket, Policy=_write_grant(partition, bucket, ctx.account, ca))
    twin_ca = _active_root(ctx, pca, partition, "nobkeyroot")
    s3.put_bucket_policy(Bucket=twin, Policy=_write_grant(partition, twin, ctx.account, twin_ca))
    leaf_arn = _leaf(pca, partition, ca, leaf_cn)
    twin_leaf = _leaf(pca, partition, twin_ca, twin_cn)

    assert _private_ca_scope(kms, key["KeyId"]) == object_scope, "the object-ARN scope did not persist"
    left = ctx.time_left()
    refused = _report_refusal(
        pca, ca, bucket, 600.0 if left is None else max(5.0, min(600.0, left - 90.0)))
    assert refused == _BUCKET_REFUSAL, f"the object-ARN-scoped key grant gave {refused!r}"
    left_over = s3.list_objects_v2(Bucket=bucket).get("KeyCount")
    assert left_over == 0, f"the refused report still left {left_over!r} object(s) in the bucket"

    # the same object-ARN grant serves the bucket whose objects are encrypted without a Bucket Key
    twin_key = _stored_report(ctx, pca, twin_ca, twin)
    _one_row(_report_rows(s3, twin, twin_key, key["Arn"], False), twin_leaf, twin_cn)

    # a Bucket Key is derived under the bucket's own ARN as the encryption context
    bucket_scope = [f"arn:{partition}:s3:::{bucket}"]
    kms.put_key_policy(KeyId=key["KeyId"], PolicyName="default", Policy=_with_private_ca_use(
        kms.get_key_policy(KeyId=key["KeyId"], PolicyName="default")["Policy"], bucket_scope))
    assert _private_ca_scope(kms, key["KeyId"]) == bucket_scope, "the bucket-ARN scope did not persist"

    report_key = _stored_report(ctx, pca, ca, bucket)
    _one_row(_report_rows(s3, bucket, report_key, key["Arn"], True), leaf_arn, leaf_cn)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
