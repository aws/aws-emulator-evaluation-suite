"""freertos-signing-job-signature-verifies-against-imported-certificate."""
from __future__ import annotations

import base64
import datetime
import json
import re
import time
import uuid

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from behavioral_harness import tags

CHECK = "freertos-signing-job-signature-verifies-against-imported-certificate"
GROUP = "code-signing"
SERVICES = ["acm", "signer"]

_PLATFORM = "AmazonFreeRTOS-Default"
_IMAGE = b"\x7fFW-image:" + bytes(range(64)) + b":end"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _code_signing_pair():
    """A fresh P-256 key and a self-signed certificate restricted to code signing, both PEM."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "device image publisher")])
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=10)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=180))
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return cert, cert.public_bytes(serialization.Encoding.PEM), key_pem


def _verifies(public_key, signature: bytes, data: bytes) -> bool:
    try:
        public_key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _cancel_if_active(signer, name: str) -> None:
    if signer.get_signing_profile(profileName=name)["status"] == "Active":
        signer.cancel_signing_profile(profileName=name)


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _until(ctx, read, done, wanted: float, what: str):
    """Poll ``read()`` until ``done(value)``; raise naming the last value when the wait runs out."""
    deadline = time.monotonic() + _cap(ctx, wanted)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last value {value!r}")
        time.sleep(2)


def _delete_once_unused(ctx, acm, arn: str) -> None:
    """Delete the certificate after ACM stops listing users; a canceled profile releases it."""
    _until(ctx, lambda: acm.describe_certificate(CertificateArn=arn)["Certificate"].get("InUseBy", []),
           lambda v: not v, 120.0, "the certificate stayed in use")
    acm.delete_certificate(CertificateArn=arn)


def _error(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data", "plane:control")
def run(ctx) -> None:
    """A FreeRTOS signing job signs the S3 image with the imported ACM certificate's key, and ACM
    holds the certificate in use by the profile until the profile is canceled.
    """
    acm = ctx.client("acm")
    s3 = ctx.client("s3")
    signer = ctx.client("signer")

    bucket = ctx.unique_name("sim2real-xsvc-image-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    version = s3.put_object(Bucket=bucket, Key="images/app.bin", Body=_IMAGE)["VersionId"]

    cert, cert_pem, key_pem = _code_signing_pair()
    cert_arn = acm.import_certificate(
        Certificate=cert_pem, PrivateKey=key_pem, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["CertificateArn"]
    ctx.on_cleanup(_teardown(lambda: _delete_once_unused(ctx, acm, cert_arn),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}",
        cert_arn,
    ), f"imported certificate ARN is {cert_arn!r}"

    profile = ctx.unique_name("sim2real_xsvc_fw_").replace("-", "_")
    put = signer.put_signing_profile(
        profileName=profile, platformId=_PLATFORM,
        signingMaterial={"certificateArn": cert_arn},
        signingParameters={"certname": "/device/publisher.pem"},
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: _cancel_if_active(signer, profile), "ResourceNotFoundException"))
    profile_arn = put["arn"]

    users = _until(
        ctx, lambda: acm.describe_certificate(CertificateArn=cert_arn)["Certificate"].get("InUseBy", []),
        lambda v: profile_arn in v, 120.0, "ACM never listed the signing profile as a user",
    )
    assert users == [profile_arn], f"InUseBy is {users!r}, expected only the new profile"

    started = signer.start_signing_job(
        source={"s3": {"bucketName": bucket, "key": "images/app.bin", "version": version}},
        destination={"s3": {"bucketName": bucket, "prefix": "signed/"}},
        profileName=profile, clientRequestToken=str(uuid.uuid4()),
    )
    job_id = started["jobId"]
    assert re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", job_id), (
        f"signing job id is {job_id!r}"
    )
    assert started["jobOwner"] == ctx.account, f"job owner is {started['jobOwner']!r}"
    job = _until(ctx, lambda: signer.describe_signing_job(jobId=job_id),
                 lambda d: d["status"] in ("Succeeded", "Failed"), 300.0,
                 "the signing job never finished")
    assert job["status"] == "Succeeded", f"job ended {job['status']!r}: {job.get('statusReason')!r}"
    assert job["signingMaterial"] == {"certificateArn": cert_arn}, (
        f"job recorded signing material {job['signingMaterial']!r}, expected the imported certificate"
    )
    assert job["platformId"] == _PLATFORM, f"job platform is {job['platformId']!r}"
    assert "signatureExpiresAt" not in job, (
        f"a certificate-based job carries signatureExpiresAt {job['signatureExpiresAt']!r}"
    )
    out = job["signedObject"]["s3"]
    assert out["bucketName"] == bucket and out["key"].startswith("signed/"), (
        f"signed object written to {out!r}, outside the requested destination"
    )

    envelope = json.loads(s3.get_object(Bucket=bucket, Key=out["key"])["Body"].read())
    payload = base64.b64decode(envelope["payload"])
    assert payload == _IMAGE, f"signed payload {payload!r} differs from the source image"
    assert envelope["rawPayloadSize"] == len(_IMAGE), (
        f"rawPayloadSize is {envelope['rawPayloadSize']!r}, the image is {len(_IMAGE)} bytes"
    )
    assert envelope["signatureAlgorithm"] == "SHA256withECDSA", (
        f"signatureAlgorithm is {envelope['signatureAlgorithm']!r}"
    )
    signature = base64.b64decode(envelope["signature"])
    public_key = cert.public_key()
    assert _verifies(public_key, signature, payload), (
        "the signature does not verify against the imported certificate's public key"
    )
    assert not _verifies(public_key, signature, payload + b"\x00"), (
        "the signature also verified over an altered image"
    )

    code, message = _error(lambda: acm.delete_certificate(CertificateArn=cert_arn))
    assert (code, message) == ("ResourceInUseException", f"Certificate {cert_arn} in account {ctx.account} is in use."), (
        f"deleting the certificate under an active profile gave {code!r}: {message!r}"
    )
    still = acm.describe_certificate(CertificateArn=cert_arn)["Certificate"]
    assert still["CertificateArn"] == cert_arn, f"certificate read back as {still['CertificateArn']!r}"

    signer.cancel_signing_profile(profileName=profile)
    _until(
        ctx, lambda: acm.describe_certificate(CertificateArn=cert_arn)["Certificate"].get("InUseBy", []),
        lambda v: profile_arn not in v, 180.0, "ACM still lists the canceled profile as a user",
    )
    acm.delete_certificate(CertificateArn=cert_arn)
    code, message = _error(lambda: acm.describe_certificate(CertificateArn=cert_arn))
    assert code == "ResourceNotFoundException", f"the deleted certificate read back with {code!r}"
    assert message == f"Could not find certificate {cert_arn}.", f"message was {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
