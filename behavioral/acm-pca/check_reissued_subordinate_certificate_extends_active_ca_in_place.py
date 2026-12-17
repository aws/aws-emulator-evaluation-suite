"""reissued-subordinate-certificate-extends-active-ca-in-place."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError
from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "reissued-subordinate-certificate-extends-active-ca-in-place"
GROUP = "lifecycle"
SERVICES = ["acm-pca"]

_ROOT_TPL = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_SUB_TPL = "arn:aws:acm-pca:::template/SubordinateCACertificate_PathLen0/V1"
_LEAF_TPL = "arn:aws:acm-pca:::template/EndEntityCertificate/V1"
_SIGNING = "SHA256WITHRSA"
_FIRST_SUB_DAYS = 90
_REISSUED_SUB_DAYS = 180
_LEAF_DAYS = 2
_PEM_HEADER = "-----BEGIN CERTIFICATE-----"


def _wait_budget(ctx, floor_s: float = 60.0, reserve_s: float = 90.0) -> float:
    """Seconds one wait may take: what the runner leaves the body, less a cleanup reserve."""
    left = ctx.time_left()
    if left is None:
        return 300.0
    return max(floor_s, left - reserve_s)


def _poll(read, done, budget_s: float, what: str):
    """Call read() until done(value) holds; raise naming the last value when budget_s runs out."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _ca(pca, arn: str) -> dict:
    return pca.describe_certificate_authority(CertificateAuthorityArn=arn)["CertificateAuthority"]


def _retire_ca(ctx, pca, arn: str) -> None:
    """Disable the CA if it is ACTIVE, schedule its deletion, and wait until it reads DELETED."""
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 120.0) - 5.0)
    attempts = 0
    while True:
        try:
            status = _ca(pca, arn)["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        if time.monotonic() > deadline or attempts >= 10:
            raise AssertionError(f"certificate authority still {status!r} after teardown attempts")
        attempts += 1
        try:
            if status == "ACTIVE":
                pca.update_certificate_authority(CertificateAuthorityArn=arn, Status="DISABLED")
            elif status != "CREATING":
                pca.delete_certificate_authority(
                    CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7
                )
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in (
                "ConcurrentModificationException", "InvalidStateException"
            ):
                raise
        time.sleep(min(2.0 * attempts, 8.0))


def _new_ca(ctx, pca, kind: str, mode: str, label: str) -> str:
    """Create an RSA-2048 CA of ``kind``, shape-check its ARN and register its retirement."""
    created = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048",
            "SigningAlgorithm": _SIGNING,
            "Subject": {"CommonName": ctx.unique_name(label), "Organization": "Example Corp"},
        },
        CertificateAuthorityType=kind,
        UsageMode=mode,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    arn = created["CertificateAuthorityArn"]
    ctx.on_cleanup(lambda a=arn: _retire_ca(ctx, pca, a))
    shape = rf"arn:aws[a-z-]*:acm-pca:{re.escape(ctx.region)}:{ctx.account}:certificate-authority/[0-9a-f-]{{36}}"
    assert re.fullmatch(shape, arn), f"CreateCertificateAuthority returned an ARN of unexpected shape: {arn!r}"
    return arn


def _csr(ctx, pca, arn: str) -> str:
    """The CA's CSR, once the CA has left CREATING."""
    _poll(lambda: _ca(pca, arn)["Status"], lambda s: s == "PENDING_CERTIFICATE",
          _wait_budget(ctx), "the CA reaching PENDING_CERTIFICATE")

    def read():
        try:
            return pca.get_certificate_authority_csr(CertificateAuthorityArn=arn)["Csr"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RequestInProgressException":
                return ""
            raise

    return _poll(read, bool, _wait_budget(ctx), "the CA's CSR becoming readable")


def _issue(ctx, pca, issuer: str, csr: str, template: str, days: int) -> tuple[str, str]:
    """Issue one certificate from ``issuer`` and return (pem, chain) once it is signed."""
    cert_arn = pca.issue_certificate(
        CertificateAuthorityArn=issuer, Csr=csr.encode(), SigningAlgorithm=_SIGNING,
        TemplateArn=template, Validity={"Value": days, "Type": "DAYS"},
    )["CertificateArn"]
    assert re.fullmatch(re.escape(issuer) + r"/certificate/[0-9a-f]{32}", cert_arn), (
        f"IssueCertificate returned a certificate ARN of unexpected shape: {cert_arn!r}"
    )

    def read():
        try:
            return pca.get_certificate(CertificateAuthorityArn=issuer, CertificateArn=cert_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RequestInProgressException":
                return {}
            raise

    got = _poll(read, lambda r: bool(r.get("Certificate")), _wait_budget(ctx),
                "the issued certificate becoming readable")
    return got["Certificate"], got.get("CertificateChain", "")


def _activate(ctx, pca, arn: str, cert_pem: str, chain_pem: str | None) -> None:
    kwargs = {"CertificateAuthorityArn": arn, "Certificate": cert_pem.encode()}
    if chain_pem:
        kwargs["CertificateChain"] = chain_pem.encode()
    pca.import_certificate_authority_certificate(**kwargs)
    _poll(lambda: _ca(pca, arn)["Status"], lambda s: s == "ACTIVE",
          _wait_budget(ctx), "the CA reaching ACTIVE")


def _pem_blocks(text: str) -> list[str]:
    return [_PEM_HEADER + part.rstrip() for part in (text or "").split(_PEM_HEADER)[1:]]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Importing a reissued certificate for the same key onto an ACTIVE subordinate CA keeps its ARN
    and ACTIVE state, moves NotAfter to the new expiry, serves the new certificate and signs new
    leaves under it.

    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/ca-lifecycle.html
    Reference: https://docs.aws.amazon.com/privateca/latest/APIReference/API_ImportCertificateAuthorityCertificate.html
    """
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding, rsa
        from cryptography.x509.oid import NameOID
    except ImportError as exc:
        raise RequiredToolMissing(["cryptography"]) from exc

    pca = ctx.client("acm-pca")

    root = _new_ca(ctx, pca, "ROOT", "GENERAL_PURPOSE", "sim2real-reiss-root-")
    root_pem, _ = _issue(ctx, pca, root, _csr(ctx, pca, root), _ROOT_TPL, 730)
    _activate(ctx, pca, root, root_pem, None)

    # A subordinate is the last CA in this hierarchy, so it may use the short-lived mode.
    sub = _new_ca(ctx, pca, "SUBORDINATE", "SHORT_LIVED_CERTIFICATE", "sim2real-reiss-sub-")
    sub_csr = _csr(ctx, pca, sub)
    first_pem, _ = _issue(ctx, pca, root, sub_csr, _SUB_TPL, _FIRST_SUB_DAYS)
    _activate(ctx, pca, sub, first_pem, root_pem)

    first = x509.load_pem_x509_certificate(first_pem.encode())
    before = _ca(pca, sub)
    assert before["NotAfter"].replace(microsecond=0) == first.not_valid_after_utc, (
        f"the ACTIVE subordinate reports NotAfter {before['NotAfter']!r}, "
        f"not its certificate's expiry {first.not_valid_after_utc!r}"
    )

    second_pem, _ = _issue(ctx, pca, root, sub_csr, _SUB_TPL, _REISSUED_SUB_DAYS)
    second = x509.load_pem_x509_certificate(second_pem.encode())
    spki = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    assert second.public_key().public_bytes(*spki) == first.public_key().public_bytes(*spki), (
        "the certificate reissued for the same CSR carries a different public key"
    )
    assert second.not_valid_after_utc > first.not_valid_after_utc, (
        f"the reissued certificate expires {second.not_valid_after_utc!r}, "
        f"not after the first one's {first.not_valid_after_utc!r}"
    )
    assert second.serial_number != first.serial_number, "the reissued certificate repeats the serial"

    reply = pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=sub, Certificate=second_pem.encode(),
        CertificateChain=root_pem.encode(),
    )
    assert reply["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"importing onto the ACTIVE subordinate answered {reply['ResponseMetadata']!r}"
    )

    after = _poll(
        lambda: _ca(pca, sub),
        lambda c: c["NotAfter"].replace(microsecond=0) == second.not_valid_after_utc,
        _wait_budget(ctx), "DescribeCertificateAuthority reporting the reissued certificate's expiry",
    )
    assert after["Arn"] == sub, f"the CA now describes itself under another ARN: {after['Arn']!r}"
    assert after["Status"] == "ACTIVE", f"the CA left ACTIVE after the reimport: {after['Status']!r}"
    assert after["Type"] == "SUBORDINATE", f"the CA's type changed to {after['Type']!r}"

    served = _poll(
        lambda: pca.get_certificate_authority_certificate(CertificateAuthorityArn=sub),
        lambda r: r["Certificate"].strip() == second_pem.strip(),
        _wait_budget(ctx), "GetCertificateAuthorityCertificate serving the reissued certificate",
    )
    served_chain = _pem_blocks(served.get("CertificateChain", ""))
    assert served_chain == [root_pem.strip()], (
        f"the served chain holds {len(served_chain)} block(s) that are not exactly the root certificate"
    )

    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "svc.example.com")]))
        .sign(leaf_key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode()
    )
    leaf_pem, leaf_chain = _issue(ctx, pca, sub, leaf_csr, _LEAF_TPL, _LEAF_DAYS)
    leaf = x509.load_pem_x509_certificate(leaf_pem.encode())
    second.public_key().verify(
        leaf.signature, leaf.tbs_certificate_bytes, padding.PKCS1v15(), leaf.signature_hash_algorithm
    )
    chain_blocks = _pem_blocks(leaf_chain)
    assert chain_blocks == [second_pem.strip(), root_pem.strip()], (
        f"a leaf issued after the reimport chains through {len(chain_blocks)} block(s); expected the "
        f"reissued subordinate certificate then the root, first block is the earlier certificate: "
        f"{bool(chain_blocks) and chain_blocks[0] == first_pem.strip()!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
