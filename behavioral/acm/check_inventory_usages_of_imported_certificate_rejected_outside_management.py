"""inventory-usages-of-imported-certificate-rejected-outside-management."""
from __future__ import annotations

import datetime
import hashlib
import re

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = 'inventory-usages-of-imported-certificate-rejected-outside-management'
GROUP = 'inventory'
SERVICES = ['acm']

_REFUSED = (
    "Only the organization's management account or its delegated administrator "
    "for Certificate Inventory can perform this operation."
)


def _self_signed(common_name: str) -> tuple[bytes, bytes]:
    """A fresh P-256 self-signed certificate and its key, both PEM."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(common_name)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return cert.public_bytes(serialization.Encoding.PEM), key_pem


def _der_sha256(pem: bytes) -> str:
    """The inventory identifier form: SHA-256 of the certificate's DER bytes, lowercase hex."""
    der = x509.load_pem_x509_certificate(pem).public_bytes(serialization.Encoding.DER)
    return hashlib.sha256(der).hexdigest()


def _refusal(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return err["Code"], err.get("Message", ""), status
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Listing inventory usages of the caller's own imported certificate, by its DER SHA-256, is
    refused with AccessDeniedException outside the organization's management or delegated account.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-inventory.html
    """
    acm = ctx.client("acm")
    host = f"{ctx.unique_name('sim2real-behav-inv-')}.example.com"
    cert_pem, key_pem = _self_signed(host)

    arn = acm.import_certificate(
        Certificate=cert_pem,
        PrivateKey=key_pem,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateArn"]
    ctx.on_cleanup(_teardown(lambda: acm.delete_certificate(CertificateArn=arn),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:acm:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        r":certificate/[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}",
        arn,
    ), "ImportCertificate returned a certificate ARN of an unexpected shape"

    # Positive control: the certificate is the caller's, issued, and served back byte for byte.
    desc = acm.describe_certificate(CertificateArn=arn)["Certificate"]
    assert (desc["Type"], desc["Status"], desc["DomainName"]) == ("IMPORTED", "ISSUED", host), (
        f"imported certificate reads back as {desc['Type']!r}/{desc['Status']!r}/"
        f"{desc['DomainName']!r}, expected IMPORTED/ISSUED/{host!r}"
    )
    served = acm.get_certificate(CertificateArn=arn)["Certificate"].encode()
    identifier = _der_sha256(cert_pem)
    assert _der_sha256(served) == identifier, (
        "GetCertificate served a certificate whose DER SHA-256 differs from the imported one"
    )

    # The illegal neighbour of the identifier (uppercase hex) is refused by input validation.
    code, msg, status = _refusal(
        lambda: acm.list_inventory_usages(CertificateIdentifier=identifier.upper())
    )
    assert (code, status) == ("ValidationException", 400), (
        f"an uppercase identifier gave {code!r} with HTTP {status}, expected ValidationException 400"
    )
    assert msg == (
        "1 validation error detected: Value at 'certificateIdentifier' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: [a-z0-9]{1,64}"
    ), f"uppercase-identifier message was {msg!r}"

    code, msg, status = _refusal(
        lambda: acm.list_inventory_usages(CertificateIdentifier=identifier, MaxResults=10)
    )
    assert (code, status) == ("AccessDeniedException", 400), (
        f"ListInventoryUsages of the own certificate gave {code!r} with HTTP {status}, "
        "expected AccessDeniedException 400"
    )
    assert msg == _REFUSED, f"refusal message was {msg!r}, expected {_REFUSED!r}"

    # The refused read changed nothing: the certificate is still issued and unused.
    after = acm.describe_certificate(CertificateArn=arn)["Certificate"]
    assert (after["Status"], after.get("InUseBy")) == ("ISSUED", []), (
        f"after the refusal the certificate reads {after['Status']!r} in use by "
        f"{after.get('InUseBy')!r}, expected ISSUED and unused"
    )

    acm.delete_certificate(CertificateArn=arn)
    code, msg, _ = _refusal(lambda: acm.describe_certificate(CertificateArn=arn))
    assert code == "ResourceNotFoundException", f"describing the deleted certificate gave {code!r}"
    assert arn in msg, "the not-found message does not name the deleted certificate's ARN"
    masked = msg.replace(arn, "<certificate-arn>")
    assert masked == "Could not find certificate <certificate-arn>.", (
        f"not-found message template was {masked!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
