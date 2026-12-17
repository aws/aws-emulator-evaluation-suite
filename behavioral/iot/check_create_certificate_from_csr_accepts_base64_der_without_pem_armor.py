"""create-certificate-from-csr-accepts-base64-der-without-pem-armor."""
from __future__ import annotations

import base64

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "create-certificate-from-csr-accepts-base64-der-without-pem-armor"
GROUP = "certificates"
SERVICES = ["iot"]


def _spki(public_key) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _retire_certificate(iot, cert_id):
    """Deactivate and delete one certificate; a certificate already gone is fine."""
    for call in (
        lambda: iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE"),
        lambda: iot.delete_certificate(certificateId=cert_id, forceDelete=True),
    ):
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise


def _issued_key(iot, cert_id):
    """(status, SubjectPublicKeyInfo DER) of a certificate as DescribeCertificate returns it."""
    desc = iot.describe_certificate(certificateId=cert_id)["certificateDescription"]
    cert = x509.load_pem_x509_certificate(desc["certificatePem"].encode())
    return desc["status"], _spki(cert.public_key())


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateCertificateFromCsr also takes the CSR as bare base64 DER with no PEM armor: it issues
    an INACTIVE certificate for the CSR's own key, as the PEM form of that CSR does.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_CreateCertificateFromCsr.html
    """
    iot = ctx.client("iot")
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, ctx.unique_name("sim2real-der-"))])
    csr = x509.CertificateSigningRequestBuilder().subject_name(subject).sign(key, hashes.SHA256())
    der_b64 = base64.b64encode(csr.public_bytes(serialization.Encoding.DER)).decode()
    pem = csr.public_bytes(serialization.Encoding.PEM).decode()
    assert "BEGIN" not in der_b64, "the bare encoding must carry no PEM armor"
    want = _spki(key.public_key())

    bare = iot.create_certificate_from_csr(certificateSigningRequest=der_b64, setAsActive=False)
    bare_id = bare["certificateId"]
    ctx.on_cleanup(lambda c=bare_id: _retire_certificate(iot, c))

    armored = iot.create_certificate_from_csr(certificateSigningRequest=pem, setAsActive=False)
    armored_id = armored["certificateId"]
    ctx.on_cleanup(lambda c=armored_id: _retire_certificate(iot, c))
    assert armored_id != bare_id, "the two requests returned one certificate id"

    for label, cert_id, returned in (("bare DER", bare_id, bare), ("PEM", armored_id, armored)):
        status, got = _issued_key(iot, cert_id)
        assert status == "INACTIVE", f"the {label} certificate reads status {status!r}"
        assert got == want, f"the {label} certificate carries another public key than the CSR's"
        inline = _spki(x509.load_pem_x509_certificate(returned["certificatePem"].encode())
                       .public_key())
        assert inline == want, f"the {label} create response holds a certificate for another key"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
