"""enclave-certificate-object-key-joins-role-arn-and-certificate-arn."""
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

CHECK = "enclave-certificate-object-key-joins-role-arn-and-certificate-arn"
GROUP = "nitro-enclaves"
SERVICES = ["ec2"]

_EC2_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "ec2.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _teardown(undo, *gone_codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _pem_pair() -> tuple[bytes, bytes]:
    """A fresh self-signed RSA certificate and its unencrypted private key, both PEM."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "enclave.example.com")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("enclave.example.com")]), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return cert.public_bytes(serialization.Encoding.PEM), key_pem


def _delete_certificate(acm, arn: str) -> None:
    """Delete the certificate, waiting out an association that is still being released."""
    for attempt in range(8):
        try:
            acm.delete_certificate(CertificateArn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 20))


def _role(ctx, iam, label: str) -> str:
    name = ctx.unique_name("sim2real-enclave-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_EC2_TRUST),
        Tags=[{"Key": "sim2real", "Value": label}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _associate(ec2, cert_arn: str, role_arn: str) -> dict:
    """Associate, retrying only while a just-created role is not yet visible to EC2."""
    for attempt in range(10):
        try:
            return ec2.associate_enclave_certificate_iam_role(
                CertificateArn=cert_arn, RoleArn=role_arn
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRoleArn.NotFound" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _associated(ec2, cert_arn: str) -> dict[str, tuple[str, str]]:
    roles = ec2.get_associated_enclave_certificate_iam_roles(CertificateArn=cert_arn)[
        "AssociatedRoles"
    ]
    return {
        r["AssociatedRoleArn"]: (r["CertificateS3BucketName"], r["CertificateS3ObjectKey"])
        for r in roles
    }


def _until(read, done, what: str, budget_s: float = 120.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _release_all(ec2, cert_arn: str) -> None:
    """Disassociate every role the certificate still lists."""
    for role_arn in _associated(ec2, cert_arn):
        ec2.disassociate_enclave_certificate_iam_role(CertificateArn=cert_arn, RoleArn=role_arn)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each role associated with an ACM certificate gets the S3 object key role_arn/certificate_arn,
    reported the same by the associate call and the read, and a disassociated role's entry is gone.
    """
    ec2 = ctx.client("ec2")
    acm = ctx.client("acm")
    iam = ctx.client("iam")
    label = ctx.unique_name("sim2real-enclave-cert-")

    cert_pem, key_pem = _pem_pair()
    cert_arn = acm.import_certificate(
        Certificate=cert_pem, PrivateKey=key_pem, Tags=[{"Key": "sim2real", "Value": label}]
    )["CertificateArn"]
    ctx.on_cleanup(lambda: _delete_certificate(acm, cert_arn))

    first_role = _role(ctx, iam, label)
    second_role = _role(ctx, iam, label)
    ctx.on_cleanup(lambda: _release_all(ec2, cert_arn))

    first = _associate(ec2, cert_arn, first_role)
    assert first["CertificateS3ObjectKey"] == f"{first_role}/{cert_arn}", (
        f"the first role's object key is {first['CertificateS3ObjectKey']!r}"
    )
    second = _associate(ec2, cert_arn, second_role)
    assert second["CertificateS3ObjectKey"] == f"{second_role}/{cert_arn}", (
        f"the second role's object key is {second['CertificateS3ObjectKey']!r}"
    )
    assert first["CertificateS3BucketName"] and second["CertificateS3BucketName"], (
        f"an associate answer named no bucket: {first!r} / {second!r}"
    )

    expected = {
        first_role: (first["CertificateS3BucketName"], first["CertificateS3ObjectKey"]),
        second_role: (second["CertificateS3BucketName"], second["CertificateS3ObjectKey"]),
    }
    listed = _until(
        lambda: _associated(ec2, cert_arn), lambda v: v == expected, "both associations listed"
    )
    assert listed == expected, f"the read listed {listed!r}"

    ec2.disassociate_enclave_certificate_iam_role(CertificateArn=cert_arn, RoleArn=first_role)
    remaining = _until(
        lambda: _associated(ec2, cert_arn),
        lambda v: first_role not in v,
        "the first role's association released",
    )
    assert remaining == {second_role: expected[second_role]}, (
        f"after releasing one role the read listed {remaining!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
