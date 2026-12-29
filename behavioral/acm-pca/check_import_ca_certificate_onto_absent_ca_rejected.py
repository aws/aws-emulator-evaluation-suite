"""import-ca-certificate-onto-absent-ca-rejected."""
from __future__ import annotations

import datetime
import uuid

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "import-ca-certificate-onto-absent-ca-rejected"
GROUP = "import-validation"
SERVICES = ["acm-pca"]


def _code_and_message(fn):
    """The refusal ``fn`` raises as (code, message); a call AWS accepts fails the check."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {accepted!r}")


def _signed_pair():
    """A root certificate and a subordinate CA certificate it signs, both PEM."""
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    sub_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "root.example.org")])
    sub_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sub.example.org")])
    now = datetime.datetime.now(datetime.timezone.utc)

    def build(subject, issuer, public_key, signer):
        return (
            x509.CertificateBuilder()
            .subject_name(subject).issuer_name(issuer).public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=60))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(signer, hashes.SHA256())
            .public_bytes(serialization.Encoding.PEM)
        )

    root = build(root_name, root_name, root_key.public_key(), root_key)
    sub = build(sub_name, root_name, sub_key.public_key(), root_key)
    return root, sub


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Importing a parseable CA certificate under a well-formed ARN no CA holds is refused
    ResourceNotFoundException, chain or not, while an ARN off the CA form is InvalidArnException.
    """
    pca = ctx.client("acm-pca")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    prefix = f"arn:{partition}:acm-pca:{ctx.region}:{ctx.account}:"
    absent = f"{prefix}certificate-authority/{uuid.uuid4()}"
    root_pem, sub_pem = _signed_pair()
    not_found = ("ResourceNotFoundException", "Could not find specified CA")

    alone = _code_and_message(lambda: pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=absent, Certificate=root_pem))
    assert alone == not_found, f"importing onto a CA that does not exist gave {alone!r}"

    chained = _code_and_message(lambda: pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=absent, Certificate=sub_pem, CertificateChain=root_pem))
    assert chained == not_found, (
        f"a subordinate certificate with its signing chain onto a missing CA gave {chained!r}"
    )

    # The CA-form ARN is what reaches the lookup: one without the certificate-authority/ id is
    # refused for its form instead.
    off_form = _code_and_message(lambda: pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=f"{prefix}{uuid.uuid4()}", Certificate=root_pem))
    assert off_form == ("InvalidArnException", "Not a valid arn."), (
        f"an ARN without the certificate-authority resource type gave {off_form!r}"
    )

    # Independent read: the import left no CA under that ARN, and Describe says so the same way.
    described = _code_and_message(
        lambda: pca.describe_certificate_authority(CertificateAuthorityArn=absent))
    assert described == not_found, f"describing the ARN after the refused imports gave {described!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
