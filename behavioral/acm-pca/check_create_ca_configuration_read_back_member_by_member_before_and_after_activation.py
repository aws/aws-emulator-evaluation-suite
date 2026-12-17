"""create-ca-configuration-read-back-member-by-member-before-and-after-activation."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError
from cryptography import x509

from behavioral_harness import tags

CHECK = "create-ca-configuration-read-back-member-by-member-before-and-after-activation"
GROUP = "representation"
SERVICES = ["acm-pca"]

_SELF_SIGN = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_CA_ID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ca(pca, arn: str) -> dict:
    return pca.describe_certificate_authority(CertificateAuthorityArn=arn)["CertificateAuthority"]


def _reach(pca, arn: str, status: str, budget_s: float = 120.0) -> dict:
    deadline = time.monotonic() + budget_s
    ca = _ca(pca, arn)
    while ca["Status"] != status:
        if time.monotonic() > deadline:
            raise AssertionError(f"CA stayed {ca['Status']!r}, expected {status!r}")
        time.sleep(2)
        ca = _ca(pca, arn)
    return ca


def _ready(fn, budget_s: float = 120.0):
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RequestInProgressException":
                raise
            if time.monotonic() > deadline:
                raise
        time.sleep(2)


def _remove(pca, arn: str) -> None:
    """Disable an active CA, then delete it with the shortest restore window."""
    state = _ca(pca, arn)["Status"]
    if state == "DELETED":
        return
    if state == "ACTIVE":
        pca.update_certificate_authority(CertificateAuthorityArn=arn, Status="DISABLED")
    pca.delete_certificate_authority(CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7)


def _compare(sent: dict, got: dict, path: str, state: str) -> None:
    """Every member ``sent`` set reads back with the same value, recursively."""
    for key, value in sent.items():
        assert key in got, f"in {state}, {path}{key} is missing from DescribeCertificateAuthority"
        if isinstance(value, dict):
            _compare(value, got[key], f"{path}{key}.", state)
        else:
            assert got[key] == value, (
                f"in {state}, {path}{key} reads back as {got[key]!r}, created as {value!r}"
            )


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The key and signing algorithms, every subject member and the usage mode a CA is created with
    read back from DescribeCertificateAuthority unchanged before and after its certificate is
    installed; the KeyUsage requested in CsrExtensions is carried in the CA's generated CSR.
    """
    pca = ctx.client("acm-pca")
    config = {
        "KeyAlgorithm": "RSA_2048",
        "SigningAlgorithm": "SHA512WITHRSA",
        "Subject": {
            "Country": "US",
            "Organization": "Example Corp",
            "OrganizationalUnit": "Platform Trust",
            "State": "Washington",
            "Locality": "Seattle",
            "CommonName": ctx.unique_name("sim2real-cfgread")[:60],
            "Title": "Issuing Authority",
            "Pseudonym": "pki-root",
        },
    }
    key_usage = {"DigitalSignature": True, "KeyCertSign": True, "CRLSign": True}
    resp = pca.create_certificate_authority(
        CertificateAuthorityType="ROOT",
        CertificateAuthorityConfiguration={**config, "CsrExtensions": {"KeyUsage": key_usage}},
        UsageMode="GENERAL_PURPOSE",
        KeyStorageSecurityStandard="FIPS_140_2_LEVEL_3_OR_HIGHER",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    arn = resp["CertificateAuthorityArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _remove(pca, a), "ResourceNotFoundException"))
    prefix = f"arn:aws:acm-pca:{re.escape(ctx.region)}:{ctx.account}:certificate-authority/"
    assert re.fullmatch(prefix + _CA_ID, arn), (
        f"the CA ARN ({len(arn)} chars) is not under this Region and account as "
        "certificate-authority/<uuid>"
    )

    pending = _reach(pca, arn, "PENDING_CERTIFICATE")
    expected_top = {"Arn": arn, "Type": "ROOT", "UsageMode": "GENERAL_PURPOSE",
                    "KeyStorageSecurityStandard": "FIPS_140_2_LEVEL_3_OR_HIGHER"}
    _compare(expected_top, pending, "", "PENDING_CERTIFICATE")
    _compare(config, pending["CertificateAuthorityConfiguration"],
             "CertificateAuthorityConfiguration.", "PENDING_CERTIFICATE")

    csr = _ready(lambda: pca.get_certificate_authority_csr(CertificateAuthorityArn=arn))["Csr"]
    usage = x509.load_pem_x509_csr(csr.encode()).extensions.get_extension_for_class(
        x509.KeyUsage).value
    flags = (usage.digital_signature, usage.key_cert_sign, usage.crl_sign, usage.key_encipherment)
    assert flags == (True, True, True, False), (
        f"CSR KeyUsage (digitalSignature, keyCertSign, cRLSign, keyEncipherment) is {flags!r}"
    )
    issued = pca.issue_certificate(
        CertificateAuthorityArn=arn, Csr=csr.encode(), SigningAlgorithm="SHA512WITHRSA",
        TemplateArn=_SELF_SIGN, Validity={"Value": 1, "Type": "YEARS"},
    )["CertificateArn"]
    assert re.fullmatch(re.escape(arn) + r"/certificate/[0-9a-f]{32}", issued), (
        f"the issued certificate ARN ({len(issued)} chars) is not the CA ARN followed by "
        "/certificate/<32 hex digits>"
    )
    pem = _ready(
        lambda: pca.get_certificate(CertificateAuthorityArn=arn, CertificateArn=issued)
    )["Certificate"]
    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=arn, Certificate=pem.encode()
    )

    active = _reach(pca, arn, "ACTIVE")
    _compare(expected_top, active, "", "ACTIVE")
    _compare(config, active["CertificateAuthorityConfiguration"],
             "CertificateAuthorityConfiguration.", "ACTIVE")
    assert active["CreatedAt"] == pending["CreatedAt"], (
        f"CreatedAt moved on activation: {pending['CreatedAt']!r} -> {active['CreatedAt']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
