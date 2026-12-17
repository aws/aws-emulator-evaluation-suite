"""update-ca-crl-expiration-in-days-out-of-range-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-ca-crl-expiration-in-days-out-of-range-rejected"
GROUP = "validation"
SERVICES = ["acm-pca"]

_ROOT_TEMPLATE = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_RANGE_MSG = (
    "1 validation error detected: Value at "
    "'revocationConfiguration.crlConfiguration.expirationInDays' failed to satisfy constraint: "
    "Member must have value {bound}"
)


def _refusal(fn):
    """The (code, message) a refused call raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused, but AWS accepted it: {answer!r}")


def _wait(probe, done, what, budget_s=240.0):
    """Re-read ``probe`` every 2 s until ``done`` holds; raise naming the last value otherwise."""
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        seen = probe()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {seen!r}")
        time.sleep(2)


def _ca(pca, arn):
    return pca.describe_certificate_authority(CertificateAuthorityArn=arn)["CertificateAuthority"]


def _pending_value(fn):
    """Call ``fn`` until AWS stops answering RequestInProgressException; return its answer."""
    def probe():
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RequestInProgressException":
                raise
            return None
    return _wait(probe, lambda v: v is not None, "the in-progress read")


def _bucket_gone(s3, bucket):
    """Empty ``bucket`` of every object version and delete it; a missing bucket is already gone."""
    try:
        pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
        for page in pages:
            doomed = [{"Key": o["Key"], "VersionId": o["VersionId"]}
                      for o in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _retire_ca(pca, arn):
    """Turn CRLs off, disable and delete the CA, and wait until it reads DELETED."""
    try:
        state = _ca(pca, arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if state["Status"] == "DELETED":
        return
    if state["Status"] in ("ACTIVE", "DISABLED"):
        crl = state.get("RevocationConfiguration", {}).get("CrlConfiguration", {})
        if crl.get("Enabled"):
            pca.update_certificate_authority(
                CertificateAuthorityArn=arn,
                RevocationConfiguration={"CrlConfiguration": {"Enabled": False}},
            )
    if state["Status"] == "ACTIVE":
        pca.update_certificate_authority(CertificateAuthorityArn=arn, Status="DISABLED")
        _wait(lambda: _ca(pca, arn)["Status"], lambda s: s == "DISABLED", "disabling the CA")
    pca.delete_certificate_authority(CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7)
    _wait(lambda: _ca(pca, arn)["Status"], lambda s: s == "DELETED", "deleting the CA")


def _crl_days(pca, arn):
    crl = _ca(pca, arn).get("RevocationConfiguration", {}).get("CrlConfiguration", {})
    return crl.get("ExpirationInDays")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateCertificateAuthority takes a CRL ExpirationInDays of 1 and of 5000 on an active CA and
    refuses 0 and 5001 with a ValidationException, leaving the stored value unchanged.
    """
    pca = ctx.client("acm-pca")
    raw = ctx.client("acm-pca", config=Config(parameter_validation=False))
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-crl-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _bucket_gone(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    created = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048",
            "SigningAlgorithm": "SHA256WITHRSA",
            "Subject": {"CommonName": "crl-window.example.com", "Organization": "Example Corp"},
        },
        CertificateAuthorityType="ROOT",
        UsageMode="SHORT_LIVED_CERTIFICATE",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ca_arn = created["CertificateAuthorityArn"]
    ctx.on_cleanup(lambda: _retire_ca(pca, ca_arn))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:acm-pca:{re.escape(ctx.region)}:{ctx.account}:certificate-authority/"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", ca_arn,
    ), f"CreateCertificateAuthority returned an ARN of an unexpected form: {ca_arn!r}"

    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "acm-pca.amazonaws.com"},
             "Action": ["s3:GetBucketAcl", "s3:GetBucketLocation"],
             "Resource": f"arn:aws:s3:::{bucket}",
             "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account},
                           "ArnEquals": {"aws:SourceArn": ca_arn}}},
            {"Effect": "Allow", "Principal": {"Service": "acm-pca.amazonaws.com"},
             "Action": ["s3:PutObject"],
             "Resource": f"arn:aws:s3:::{bucket}/*",
             "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account},
                           "ArnEquals": {"aws:SourceArn": ca_arn}}},
        ],
    }))

    _wait(lambda: _ca(pca, ca_arn)["Status"], lambda s: s == "PENDING_CERTIFICATE",
          "the CA reaching PENDING_CERTIFICATE")
    csr = _pending_value(lambda: pca.get_certificate_authority_csr(CertificateAuthorityArn=ca_arn))
    issued = pca.issue_certificate(
        CertificateAuthorityArn=ca_arn, Csr=csr["Csr"], SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=_ROOT_TEMPLATE, Validity={"Type": "DAYS", "Value": 30},
    )
    assert re.fullmatch(re.escape(ca_arn) + r"/certificate/[0-9a-f]{32}", issued["CertificateArn"]), (
        f"IssueCertificate returned a certificate ARN of an unexpected form: "
        f"{issued['CertificateArn']!r}")
    root = _pending_value(lambda: pca.get_certificate(
        CertificateAuthorityArn=ca_arn, CertificateArn=issued["CertificateArn"]))
    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=ca_arn, Certificate=root["Certificate"])
    _wait(lambda: _ca(pca, ca_arn)["Status"], lambda s: s == "ACTIVE", "the CA becoming ACTIVE")

    def crl(days):
        return {"CrlConfiguration": {
            "Enabled": True, "ExpirationInDays": days, "S3BucketName": bucket,
            "S3ObjectAcl": "BUCKET_OWNER_FULL_CONTROL"}}

    for accepted, below_or_above, bound in (
        (1, 0, "greater than or equal to 1"),
        (5000, 5001, "less than or equal to 5000"),
    ):
        pca.update_certificate_authority(
            CertificateAuthorityArn=ca_arn, RevocationConfiguration=crl(accepted))
        stored = _wait(lambda: _crl_days(pca, ca_arn), lambda d: d == accepted,
                       f"ExpirationInDays {accepted} being stored")
        assert stored == accepted, f"stored ExpirationInDays {stored!r}, expected {accepted}"

        got = _refusal(lambda v=below_or_above: raw.update_certificate_authority(
            CertificateAuthorityArn=ca_arn, RevocationConfiguration=crl(v)))
        assert got == ("ValidationException", _RANGE_MSG.format(bound=bound)), (
            f"ExpirationInDays {below_or_above} must be refused as out of range; got {got!r}")

        after = _crl_days(pca, ca_arn)
        assert after == accepted, (
            f"the refused value {below_or_above} changed the stored ExpirationInDays to {after!r}; "
            f"expected it to stay {accepted}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
