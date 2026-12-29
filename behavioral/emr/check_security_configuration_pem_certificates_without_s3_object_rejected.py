"""security-configuration-pem-certificates-without-s3-object-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "security-configuration-pem-certificates-without-s3-object-rejected"
GROUP = "security-configurations"
SERVICES = ["emr"]

ARCHIVE_KEY = "tls/certificates.zip"


def _in_transit_document(s3_object=None):
    """In-transit encryption only, with PEM certificates as the provider."""
    tls = {"CertificateProviderType": "PEM"}
    if s3_object is not None:
        tls["S3Object"] = s3_object
    return json.dumps({"EncryptionConfiguration": {
        "EnableInTransitEncryption": True,
        "EnableAtRestEncryption": False,
        "InTransitEncryptionConfiguration": {"TLSCertificateConfiguration": tls},
    }})


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _read_back(emr, name):
    """DescribeSecurityConfiguration, retried a bounded number of times while the new name is unseen."""
    for attempt in range(10):
        try:
            return emr.describe_security_configuration(Name=name)
        except ClientError as exc:
            err = exc.response["Error"]
            unseen = err["Message"] == f'Security configuration with name "{name}" does not exist.'
            if not unseen or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 10))
    return None


def _delete_config(emr, name):
    try:
        emr.delete_security_configuration(Name=name)
    except ClientError as exc:
        err = exc.response["Error"]
        if not (err["Code"] == "InvalidRequestException"
                and err["Message"] == f'Security configuration with name "{name}" does not exist.'):
            raise


def _drop_bucket(s3, bucket):
    try:
        s3.delete_object(Bucket=bucket, Key=ARCHIVE_KEY)
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _archive() -> bytes:
    """A zip holding the two file names the PEM provider documents as required."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("privateKey.pem", "placeholder private key\n")
        zf.writestr("certificateChain.pem", "placeholder certificate chain\n")
    return buf.getvalue()


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateSecurityConfiguration refuses in-transit encryption with PEM certificates and no
    S3Object, storing nothing; the same document naming the check's own zip in S3 is stored.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-create-security-configuration.html
    """
    emr, s3 = ctx.client("emr"), ctx.client("s3")
    bucket = ctx.unique_name("sim2real-secconf-pem-").lower()
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    # S3 refuses a LocationConstraint naming us-east-1, the one Region that takes none.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    s3.put_object(Bucket=bucket, Key=ARCHIVE_KEY, Body=_archive())

    name = ctx.unique_name("sim2real-secconf-pem-")
    ctx.on_cleanup(lambda n=name: _delete_config(emr, n))

    code, message = _refusal(lambda: emr.create_security_configuration(
        Name=name, SecurityConfiguration=_in_transit_document()))
    assert code == "InvalidRequestException", f"PEM without S3Object was refused with {code!r}"
    want = "Invalid security configuration; S3Object is required for 'PEM' TLSCertificateConfiguration."
    assert message == want, f"expected the message {want!r}, got {message!r}"

    code, message = _refusal(lambda: emr.describe_security_configuration(Name=name))
    assert (code, message) == (
        "InvalidRequestException", f'Security configuration with name "{name}" does not exist.'
    ), f"after the refused create, DescribeSecurityConfiguration answered {code!r}: {message!r}"

    location = f"s3://{bucket}/{ARCHIVE_KEY}"
    created = emr.create_security_configuration(
        Name=name, SecurityConfiguration=_in_transit_document(location))
    assert created["Name"] == name, f"CreateSecurityConfiguration named {created['Name']!r}"

    stored = _read_back(emr, name)
    tls = json.loads(stored["SecurityConfiguration"])["EncryptionConfiguration"][
        "InTransitEncryptionConfiguration"]["TLSCertificateConfiguration"]
    assert tls == {"CertificateProviderType": "PEM", "S3Object": location}, (
        f"the stored TLS provider is {tls!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
