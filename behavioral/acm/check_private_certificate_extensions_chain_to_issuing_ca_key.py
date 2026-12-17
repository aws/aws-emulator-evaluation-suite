"""private-certificate-extensions-chain-to-issuing-ca-key."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.x509.oid import ExtendedKeyUsageOID

from behavioral_harness import tags

CHECK = "private-certificate-extensions-chain-to-issuing-ca-key"
GROUP = "data-plane"
SERVICES = ["acm"]

_ROOT_CA_TEMPLATE = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_CA_ARN = re.compile(
    r"^arn:aws[a-z-]*:acm-pca:[a-z0-9-]+:\d{12}:certificate-authority/[0-9a-f-]{36}$"
)
_CERT_ARN = re.compile(r"^arn:aws[a-z-]*:acm:[a-z0-9-]+:\d{12}:certificate/[0-9a-f-]{36}$")
_PEM_BLOCK = re.compile(
    rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+?-----END CERTIFICATE-----"
)

# DescribeCertificate names for the X.509 KeyUsage bits.
_KEY_USAGE_BITS = {
    "DIGITAL_SIGNATURE": "digital_signature",
    "NON_REPUDIATION": "content_commitment",
    "KEY_ENCIPHERMENT": "key_encipherment",
    "DATA_ENCIPHERMENT": "data_encipherment",
    "KEY_AGREEMENT": "key_agreement",
    "CERTIFICATE_SIGNING": "key_cert_sign",
    "CRL_SIGNING": "crl_sign",
}


def _wait_for(read, done, what, ctx, *, floor_s=60.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` when the budget runs out."""
    left = ctx.time_left()
    budget_s = max(floor_s, (left - 60.0) if left is not None else 300.0)
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {last!r}")
        time.sleep(2)


def _absent_if(*codes):
    """``fn()``'s result, or None when it raises one of ``codes`` (not ready yet)."""

    def call(fn):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return None
            raise

    return call


def _ca_status(pca, ca_arn):
    return pca.describe_certificate_authority(CertificateAuthorityArn=ca_arn)[
        "CertificateAuthority"
    ]["Status"]


def _retire_ca(ctx, pca, ca_arn):
    """Disable the CA if active, schedule its deletion, and wait until it reads DELETED."""
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 120.0) - 5.0)
    for _ in range(30):
        try:
            status = _ca_status(pca, ca_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        if time.monotonic() > deadline:
            break
        try:
            if status == "ACTIVE":
                pca.update_certificate_authority(CertificateAuthorityArn=ca_arn, Status="DISABLED")
            elif status in ("PENDING_CERTIFICATE", "DISABLED", "FAILED", "EXPIRED"):
                pca.delete_certificate_authority(
                    CertificateAuthorityArn=ca_arn, PermanentDeletionTimeInDays=7
                )
        except ClientError as exc:
            # The CA is still moving between states; read it again.
            if exc.response["Error"]["Code"] not in (
                "InvalidStateException", "ConcurrentModificationException"
            ):
                raise
        time.sleep(2)
    raise AssertionError(f"the private CA did not reach DELETED; last status {status!r}")


def _delete_certificate(acm, cert_arn):
    try:
        acm.delete_certificate(CertificateArn=cert_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _pem_bytes(value) -> bytes:
    return value.encode("ascii") if isinstance(value, str) else value


def _ext(cert, cls):
    try:
        return cert.extensions.get_extension_for_class(cls)
    except x509.ExtensionNotFound:
        raise AssertionError(f"certificate {cert.subject.rfc4514_string()!r} has no {cls.__name__}")


def _stand_up_root_ca(ctx, pca):
    """A self-signed RSA root CA of this check's own, ACTIVE, with its teardown registered."""
    common_name = ctx.unique_name("sim2real-x509root-").rstrip("-")
    ca_arn = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048",
            "SigningAlgorithm": "SHA256WITHRSA",
            "Subject": {"CommonName": common_name, "Organization": "Example Corp"},
        },
        CertificateAuthorityType="ROOT",
        UsageMode="GENERAL_PURPOSE",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(lambda arn=ca_arn: _retire_ca(ctx, pca, arn))
    assert _CA_ARN.match(ca_arn), f"CreateCertificateAuthority returned {ca_arn!r}"

    _wait_for(lambda: _ca_status(pca, ca_arn), lambda s: s == "PENDING_CERTIFICATE",
              "CA status PENDING_CERTIFICATE", ctx)
    tolerant = _absent_if("RequestInProgressException")
    csr = _wait_for(
        lambda: tolerant(lambda: pca.get_certificate_authority_csr(CertificateAuthorityArn=ca_arn)),
        bool, "the CA's CSR", ctx,
    )["Csr"]
    root_arn = pca.issue_certificate(
        CertificateAuthorityArn=ca_arn,
        Csr=_pem_bytes(csr),
        SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=_ROOT_CA_TEMPLATE,
        Validity={"Value": 2, "Type": "YEARS"},
    )["CertificateArn"]
    root = _wait_for(
        lambda: tolerant(
            lambda: pca.get_certificate(CertificateAuthorityArn=ca_arn, CertificateArn=root_arn)
        ),
        bool, "the signed root certificate", ctx,
    )
    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=ca_arn, Certificate=_pem_bytes(root["Certificate"])
    )
    _wait_for(lambda: _ca_status(pca, ca_arn), lambda s: s == "ACTIVE", "CA status ACTIVE", ctx)
    return ca_arn, common_name


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A certificate ACM issues from a private CA is an end-entity X.509 leaf whose Authority Key
    Identifier names the CA in its chain, signed by that CA, with the key and extended key usages
    DescribeCertificate reports, so TLS clients that trust the CA can build and accept the path.
    """
    acm = ctx.client("acm")
    pca = ctx.client("acm-pca")

    ca_arn, ca_common_name = _stand_up_root_ca(ctx, pca)

    domain = f"{ctx.unique_name('sim2real-leaf-').rstrip('-').lower()}.example.com"
    cert_arn = acm.request_certificate(
        DomainName=domain,
        ValidationMethod="DNS",
        CertificateAuthorityArn=ca_arn,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateArn"]
    ctx.on_cleanup(lambda arn=cert_arn: _delete_certificate(acm, arn))
    assert _CERT_ARN.match(cert_arn), f"RequestCertificate returned {cert_arn!r}"

    detail = _wait_for(
        lambda: acm.describe_certificate(CertificateArn=cert_arn)["Certificate"],
        lambda c: c["Status"] == "ISSUED", "certificate status ISSUED", ctx,
    )

    got = acm.get_certificate(CertificateArn=cert_arn)
    leaf = x509.load_pem_x509_certificate(_pem_bytes(got["Certificate"]))
    chain_blocks = _PEM_BLOCK.findall(_pem_bytes(got["CertificateChain"]))
    assert len(chain_blocks) == 1, (
        f"a root CA's leaf should carry a one-certificate chain, got {len(chain_blocks)} blocks"
    )
    issuer = x509.load_pem_x509_certificate(chain_blocks[0])

    # The leaf names its issuer by DN and key id, and the CA's key really signed it.
    assert leaf.issuer == issuer.subject, (
        f"leaf issuer {leaf.issuer.rfc4514_string()!r} != CA subject "
        f"{issuer.subject.rfc4514_string()!r}"
    )
    issuer_cn = issuer.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
    assert issuer_cn == ca_common_name, f"CA common name {issuer_cn!r}, expected {ca_common_name!r}"
    issuer.public_key().verify(
        leaf.signature, leaf.tbs_certificate_bytes, padding.PKCS1v15(),
        leaf.signature_hash_algorithm,
    )
    ca_ski = _ext(issuer, x509.SubjectKeyIdentifier).value.digest
    aki = _ext(leaf, x509.AuthorityKeyIdentifier).value
    assert aki.key_identifier == ca_ski, (
        f"leaf AuthorityKeyIdentifier {aki.key_identifier.hex() if aki.key_identifier else None!r}"
        f" != chain[0] SubjectKeyIdentifier {ca_ski.hex()!r}"
    )

    leaf_ski = _ext(leaf, x509.SubjectKeyIdentifier).value.digest
    assert len(leaf_ski) > 0 and leaf_ski != ca_ski, (
        f"leaf SubjectKeyIdentifier {leaf_ski.hex()!r} is empty or repeats the CA's"
    )

    basic = _ext(leaf, x509.BasicConstraints)
    assert basic.value.ca is False, f"leaf BasicConstraints CA={basic.value.ca!r}, expected False"
    assert basic.critical is False, f"leaf BasicConstraints critical={basic.critical!r}"
    ca_basic = _ext(issuer, x509.BasicConstraints).value
    assert ca_basic.ca is True, f"chain[0] BasicConstraints CA={ca_basic.ca!r}, expected True"

    key_usage = _ext(leaf, x509.KeyUsage)
    assert key_usage.critical is True, f"leaf KeyUsage critical={key_usage.critical!r}"
    set_bits = {
        name for name, attr in _KEY_USAGE_BITS.items() if getattr(key_usage.value, attr)
    }
    reported_ku = {k["Name"] for k in detail["KeyUsages"]}
    assert set_bits == reported_ku, (
        f"leaf KeyUsage bits {sorted(set_bits)!r} != DescribeCertificate KeyUsages "
        f"{sorted(reported_ku)!r}"
    )
    assert set_bits == {"DIGITAL_SIGNATURE", "KEY_ENCIPHERMENT"}, (
        f"leaf KeyUsage bits {sorted(set_bits)!r}"
    )

    eku = {o.dotted_string for o in _ext(leaf, x509.ExtendedKeyUsage).value}
    reported_eku = {e["OID"] for e in detail["ExtendedKeyUsages"]}
    assert eku == reported_eku, (
        f"leaf ExtendedKeyUsage {sorted(eku)!r} != DescribeCertificate ExtendedKeyUsages "
        f"{sorted(reported_eku)!r}"
    )
    assert eku == {
        ExtendedKeyUsageOID.SERVER_AUTH.dotted_string,
        ExtendedKeyUsageOID.CLIENT_AUTH.dotted_string,
    }, f"leaf ExtendedKeyUsage {sorted(eku)!r}"

    sans = _ext(leaf, x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    assert sans == [domain], f"leaf DNS SubjectAlternativeNames {sans!r}, expected [{domain!r}]"
    assert leaf.serial_number == int(detail["Serial"].replace(":", ""), 16), (
        f"leaf serial {leaf.serial_number:x} != DescribeCertificate Serial {detail['Serial']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
