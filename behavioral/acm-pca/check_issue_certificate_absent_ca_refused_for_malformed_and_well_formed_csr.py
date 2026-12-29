"""issue-certificate-absent-ca-refused-for-malformed-and-well-formed-csr."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "issue-certificate-absent-ca-refused-for-malformed-and-well-formed-csr"
GROUP = "absent-ca"
SERVICES = ["acm-pca"]

_NO_CA = ("ResourceNotFoundException", "Could not find specified CA")


def _csr_pem(common_name: str) -> bytes:
    """A well-formed PEM CSR for a fresh P-256 key."""
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
           .sign(key, hashes.SHA256()))
    return csr.public_bytes(serialization.Encoding.PEM)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an issued certificate is a defect."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"IssueCertificate on a CA that does not exist returned {sorted(got)!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """IssueCertificate naming an absent CA is refused with ResourceNotFoundException whether its
    CSR is malformed or well formed, and DescribeCertificateAuthority of that CA draws the same;
    only the absent-CA refusal is graded, since a CSR refusal on its own needs a live CA.
    """
    pca = ctx.client("acm-pca")
    absent = f"arn:aws:acm-pca:{ctx.region}:{ctx.account}:certificate-authority/{uuid.uuid4()}"
    good_csr = _csr_pem("sim2real.example.com")
    bad_csr = b"-----BEGIN CERTIFICATE REQUEST-----\nbm90IGEgY3Ny\n-----END CERTIFICATE REQUEST-----\n"

    def issue(csr: bytes):
        return lambda: pca.issue_certificate(
            CertificateAuthorityArn=absent, Csr=csr, SigningAlgorithm="SHA256WITHECDSA",
            Validity={"Type": "DAYS", "Value": 1},
        )

    both = _refusal(issue(bad_csr))
    assert both == _NO_CA, (
        f"a malformed CSR sent to an absent CA drew {both!r}, expected {_NO_CA!r}"
    )

    csr_fixed = _refusal(issue(good_csr))
    assert csr_fixed == _NO_CA, (
        f"the same call with a well-formed CSR drew {csr_fixed!r}, expected {_NO_CA!r}"
    )

    described = _refusal(lambda: pca.describe_certificate_authority(CertificateAuthorityArn=absent))
    assert described == _NO_CA, f"DescribeCertificateAuthority of the absent CA drew {described!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
