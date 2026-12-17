"""repeated-acm-permission-accepted-narrower-grant-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "repeated-acm-permission-accepted-narrower-grant-rejected"
GROUP = "permissions"
SERVICES = ["acm", "acm-pca"]

_SELF_SIGN_TEMPLATE = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_ACM = "acm.amazonaws.com"
_RENEWAL_ACTIONS = ["GetCertificate", "IssueCertificate", "ListPermissions"]


def _wait_for(read, done, *, budget_s, what):
    """Re-read until done(value) holds; raise with the last value once budget_s is spent."""
    deadline = time.monotonic() + budget_s
    value = None
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _refusal(call):
    """(code, message) of the ClientError call() raises; raises if the call is accepted."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _ca_status(pca, ca_arn):
    return pca.describe_certificate_authority(CertificateAuthorityArn=ca_arn)[
        "CertificateAuthority"
    ]["Status"]


def _remove_ca(pca, ca_arn):
    """Disable the CA if it is ACTIVE, then schedule its deletion with the shortest window."""

    def undo():
        deadline = time.monotonic() + 120
        sent = set()
        while True:
            try:
                status = _ca_status(pca, ca_arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if status == "DELETED":
                return
            if status == "ACTIVE" and "disable" not in sent:
                sent.add("disable")
                pca.update_certificate_authority(CertificateAuthorityArn=ca_arn, Status="DISABLED")
            elif status in ("DISABLED", "PENDING_CERTIFICATE", "EXPIRED", "FAILED") and (
                "delete" not in sent
            ):
                sent.add("delete")
                pca.delete_certificate_authority(
                    CertificateAuthorityArn=ca_arn, PermanentDeletionTimeInDays=7
                )
            if time.monotonic() > deadline:
                raise AssertionError(f"CA still {status!r} after 120s of teardown")
            time.sleep(2)

    return undo


def _drop_permission(pca, ca_arn):
    def undo():
        try:
            pca.delete_permission(CertificateAuthorityArn=ca_arn, Principal=_ACM)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _drop_certificate(acm, cert_arn):
    def undo():
        try:
            acm.delete_certificate(CertificateArn=cert_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _acm_grants(pca, ca_arn):
    pages = pca.get_paginator("list_permissions").paginate(CertificateAuthorityArn=ca_arn)
    return [p for page in pages for p in page["Permissions"] if p["Principal"] == _ACM]


def _active_root_ca(ctx, pca):
    """A self-signed ROOT CA brought to ACTIVE by importing its own signed certificate."""
    common_name = ctx.unique_name("sim2real-xsvc-dup-")[:60]
    ca_arn = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048",
            "SigningAlgorithm": "SHA256WITHRSA",
            "Subject": {"CommonName": common_name},
        },
        CertificateAuthorityType="ROOT",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(_remove_ca(pca, ca_arn))

    _wait_for(lambda: _ca_status(pca, ca_arn), lambda s: s == "PENDING_CERTIFICATE",
              budget_s=180, what="the new CA reaching PENDING_CERTIFICATE")
    csr = pca.get_certificate_authority_csr(CertificateAuthorityArn=ca_arn)["Csr"]
    self_cert_arn = pca.issue_certificate(
        CertificateAuthorityArn=ca_arn,
        Csr=csr.encode(),
        SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=_SELF_SIGN_TEMPLATE,
        Validity={"Type": "YEARS", "Value": 3},
    )["CertificateArn"]

    def fetch():
        try:
            return pca.get_certificate(CertificateAuthorityArn=ca_arn, CertificateArn=self_cert_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RequestInProgressException":
                return {}
            raise

    pem = _wait_for(fetch, lambda r: "Certificate" in r, budget_s=120,
                    what="the self-signed CA certificate being issued")["Certificate"]
    pca.import_certificate_authority_certificate(CertificateAuthorityArn=ca_arn, Certificate=pem.encode())
    _wait_for(lambda: _ca_status(pca, ca_arn), lambda s: s == "ACTIVE",
              budget_s=120, what="the CA reaching ACTIVE")
    return ca_arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Repeating ACM's renewal grant on a private CA is accepted and keeps the one grant, a grant of
    fewer than all three renewal actions is refused, and ACM renews through the grant that stays.

    Reference: https://docs.aws.amazon.com/privateca/latest/APIReference/API_CreatePermission.html
    """
    pca = ctx.client("acm-pca")
    acm = ctx.client("acm")
    ca_arn = _active_root_ca(ctx, pca)

    def grant(actions):
        return pca.create_permission(CertificateAuthorityArn=ca_arn, Principal=_ACM, Actions=actions)

    ctx.on_cleanup(_drop_permission(pca, ca_arn))
    grant(list(_RENEWAL_ACTIONS))
    first = _wait_for(lambda: _acm_grants(pca, ca_arn), lambda g: len(g) == 1, budget_s=60,
                      what="the first grant being listed")
    assert sorted(first[0]["Actions"]) == _RENEWAL_ACTIONS, f"first grant lists {first[0]['Actions']!r}"

    # The identical grant again is accepted and changes nothing.
    grant(list(_RENEWAL_ACTIONS))
    kept = _acm_grants(pca, ca_arn)
    assert len(kept) == 1, f"expected one ACM grant after the repeated grant, found {kept!r}"
    assert kept[0]["CreatedAt"] == first[0]["CreatedAt"], (
        f"the repeated grant replaced the first: created {first[0]['CreatedAt']!r}, "
        f"now {kept[0]['CreatedAt']!r}"
    )

    # A grant to ACM naming fewer than all three renewal actions is refused.
    got = _refusal(lambda: grant(["ListPermissions"]))
    assert got == ("ValidationException", (
        "Permissions must contain all three actions [IssueCertificate, GetCertificate, "
        "ListPermissions] for ACM to perform renewals."
    )), f"a grant naming only ListPermissions answered {got!r}"
    after = _acm_grants(pca, ca_arn)
    assert len(after) == 1 and sorted(after[0]["Actions"]) == _RENEWAL_ACTIONS, (
        f"the refused narrower grant altered the ACM grant: {after!r}"
    )

    domain = f"{ctx.unique_name('sim2real-xsvc-dup-').lower()}.example.com"
    cert_arn = acm.request_certificate(
        DomainName=domain, ValidationMethod="DNS", CertificateAuthorityArn=ca_arn,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateArn"]
    ctx.on_cleanup(_drop_certificate(acm, cert_arn))
    issued = _wait_for(lambda: acm.describe_certificate(CertificateArn=cert_arn)["Certificate"],
                       lambda c: c["Status"] != "PENDING_VALIDATION", budget_s=240,
                       what="the private certificate leaving PENDING_VALIDATION")
    assert issued["Status"] == "ISSUED", f"the private certificate ended {issued['Status']!r}"
    # A private certificate becomes eligible for RenewCertificate once it has been exported.
    acm.export_certificate(CertificateArn=cert_arn, Passphrase=b"dup-check-passphrase")
    _wait_for(lambda: acm.describe_certificate(CertificateArn=cert_arn)["Certificate"],
              lambda c: c.get("RenewalEligibility") == "ELIGIBLE", budget_s=120,
              what="the exported certificate becoming ELIGIBLE")
    acm.renew_certificate(CertificateArn=cert_arn)
    renewed = _wait_for(
        lambda: acm.describe_certificate(CertificateArn=cert_arn)["Certificate"],
        lambda c: c.get("RenewalSummary", {}).get("RenewalStatus") in ("SUCCESS", "FAILED"),
        budget_s=240, what="the renewal reaching a terminal status",
    )
    assert renewed["RenewalSummary"]["RenewalStatus"] == "SUCCESS", (
        f"renewal through the kept grant ended {renewed['RenewalSummary']!r}"
    )
    assert renewed["Serial"] != issued["Serial"], "the renewed certificate kept its original serial"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
