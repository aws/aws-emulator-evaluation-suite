"""list-entry-agrees-with-describe-at-each-ca-state."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-entry-agrees-with-describe-at-each-ca-state"
GROUP = "consistency"
SERVICES = ["acm-pca"]

_ROOT_TEMPLATE = "arn:aws:acm-pca:::template/RootCACertificate/V1"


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


def _described(pca, arn: str) -> dict:
    return pca.describe_certificate_authority(CertificateAuthorityArn=arn)["CertificateAuthority"]


def _listed(pca, arn: str) -> dict | None:
    for page in pca.get_paginator("list_certificate_authorities").paginate():
        for item in page["CertificateAuthorities"]:
            if item["Arn"] == arn:
                return item
    return None


def _agreeing_views(pca, arn: str, status: str, budget_s: float = 120.0) -> tuple[dict, dict]:
    """Poll until the list entry and the describe output both show ``status``; return both."""
    deadline = time.monotonic() + budget_s
    while True:
        described = _described(pca, arn)
        listed = _listed(pca, arn)
        if described["Status"] == status and listed and listed["Status"] == status:
            return listed, described
        if time.monotonic() > deadline:
            raise AssertionError(
                f"waiting for {status!r}: describe shows {described['Status']!r}, list shows "
                f"{listed and listed['Status']!r}"
            )
        time.sleep(2)


def _same_view(listed: dict, described: dict, state: str) -> None:
    differing = sorted(
        k for k in set(listed) | set(described) if listed.get(k) != described.get(k)
    )
    assert not differing, (
        f"in {state}, list and describe differ on {differing!r}: "
        f"list {[listed.get(k) for k in differing]!r} vs "
        f"describe {[described.get(k) for k in differing]!r}"
    )


def _until_ready(fn, budget_s: float = 120.0):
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


def _discard(pca, arn: str) -> None:
    """Delete the CA, disabling it first when it is active."""
    state = _described(pca, arn)["Status"]
    if state == "DELETED":
        return
    if state == "ACTIVE":
        pca.update_certificate_authority(CertificateAuthorityArn=arn, Status="DISABLED")
    pca.delete_certificate_authority(CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListCertificateAuthorities and DescribeCertificateAuthority report the same CA identically
    in PENDING_CERTIFICATE, ACTIVE, DISABLED and DELETED, including the fields each state adds.
    """
    pca = ctx.client("acm-pca")
    arn = pca.create_certificate_authority(
        CertificateAuthorityType="ROOT",
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "EC_prime256v1",
            "SigningAlgorithm": "SHA256WITHECDSA",
            "Subject": {"CommonName": ctx.unique_name("sim2real-listdesc")[:60],
                        "Country": "US"},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _discard(pca, a), "ResourceNotFoundException"))
    owned = re.escape(f"arn:aws:acm-pca:{ctx.region}:{ctx.account}:certificate-authority/")
    uuid = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    assert re.fullmatch(owned + uuid, arn), (
        f"new CA ARN of {len(arn)} chars does not have the form "
        "arn:aws:acm-pca:<region>:<account>:certificate-authority/<uuid>"
    )

    listed, described = _agreeing_views(pca, arn, "PENDING_CERTIFICATE")
    _same_view(listed, described, "PENDING_CERTIFICATE")
    assert described["OwnerAccount"] == ctx.account, (
        f"OwnerAccount has the shape {len(described.get('OwnerAccount', ''))} chars, "
        "not the caller's account"
    )
    assert "Serial" not in described and "NotAfter" not in described, (
        f"a CA without a certificate reports validity fields: {sorted(described)!r}"
    )

    csr = _until_ready(lambda: pca.get_certificate_authority_csr(CertificateAuthorityArn=arn))
    cert_arn = pca.issue_certificate(
        CertificateAuthorityArn=arn, Csr=csr["Csr"].encode(), SigningAlgorithm="SHA256WITHECDSA",
        TemplateArn=_ROOT_TEMPLATE, Validity={"Value": 400, "Type": "DAYS"},
    )["CertificateArn"]
    assert re.fullmatch(re.escape(arn) + "/certificate/[0-9a-f]{32}", cert_arn), (
        f"issued certificate ARN of {len(cert_arn)} chars is not <CA ARN>/certificate/<32 hex>"
    )
    pem = _until_ready(
        lambda: pca.get_certificate(CertificateAuthorityArn=arn, CertificateArn=cert_arn)
    )["Certificate"]
    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=arn, Certificate=pem.encode()
    )

    listed, described = _agreeing_views(pca, arn, "ACTIVE")
    _same_view(listed, described, "ACTIVE")
    for field in ("Serial", "NotBefore", "NotAfter"):
        assert field in described, f"an ACTIVE CA lacks {field}: {sorted(described)!r}"
    span = (described["NotAfter"] - described["NotBefore"]).days
    assert 399 <= span <= 401, f"CA validity spans {span} days, expected about 400"

    pca.update_certificate_authority(CertificateAuthorityArn=arn, Status="DISABLED")
    listed, described = _agreeing_views(pca, arn, "DISABLED")
    _same_view(listed, described, "DISABLED")
    assert described["LastStateChangeAt"] >= described["CreatedAt"], (
        f"LastStateChangeAt {described['LastStateChangeAt']!r} precedes CreatedAt "
        f"{described['CreatedAt']!r}"
    )

    pca.delete_certificate_authority(CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7)
    listed, described = _agreeing_views(pca, arn, "DELETED")
    _same_view(listed, described, "DELETED")
    window = (described["RestorableUntil"] - described["LastStateChangeAt"]).days
    assert 6 <= window <= 7, f"restore window is {window} days after deletion, expected 7"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
