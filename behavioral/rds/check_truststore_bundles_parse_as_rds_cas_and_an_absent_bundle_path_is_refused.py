"""truststore-bundles-parse-as-rds-cas-and-an-absent-bundle-path-is-refused."""
from __future__ import annotations

import hashlib
import xml.etree.ElementTree as ET

import requests
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "truststore-bundles-parse-as-rds-cas-and-an-absent-bundle-path-is-refused"
GROUP = "tls"
SERVICES = ["rds"]

_HOST = "https://truststore.pki.rds.amazonaws.com"
_PEM_BEGIN = b"-----BEGIN CERTIFICATE-----"


def _fetch(ctx, path: str) -> requests.Response:
    # customer-built AWS host: the bundle URLs are dialed as the RDS guide publishes them.
    return requests.get(_HOST + path, verify=ctx.http_verify, timeout=30)


def _ca_certs(label: str, resp: requests.Response) -> list[x509.Certificate]:
    """Parse a bundle body; every certificate in it must be an Amazon RDS CA certificate."""
    assert resp.status_code == 200, f"{label} answered {resp.status_code}: {resp.text[:200]!r}"
    body = resp.content
    assert body.lstrip().startswith(_PEM_BEGIN), f"{label} is not a PEM body: {body[:80]!r}"
    certs = x509.load_pem_x509_certificates(body)
    assert len(certs) == body.count(_PEM_BEGIN), (
        f"{label}: {body.count(_PEM_BEGIN)} PEM blocks but {len(certs)} certificates parsed"
    )
    for cert in certs:
        subject = cert.subject.rfc4514_string()
        cns = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
        assert len(cns) == 1 and cns[0].startswith("Amazon RDS "), (
            f"{label}: a certificate's subject does not name Amazon RDS: {subject!r}"
        )
        basic = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        assert basic.ca is True, f"{label}: {subject!r} is not a CA certificate ({basic!r})"
    return certs


@tags("axis:rejection", "cap:c5", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """The documented global and Region RDS CA bundles parse as Amazon RDS CA certificates, the
    global bundle holds every CA DescribeCertificates lists and the Region bundle at least one of
    them, and a bundle path that does not exist is refused.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.SSL.html
    """
    region = ctx.region
    global_certs = _ca_certs("the global bundle", _fetch(ctx, "/global/global-bundle.pem"))
    regional = _ca_certs(
        f"the {region} bundle", _fetch(ctx, f"/{region}/{region}-bundle.pem")
    )

    regional_cns = {
        c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value for c in regional
    }
    assert any(f"Amazon RDS {region} " in cn for cn in regional_cns), (
        f"no certificate in the {region} bundle names {region}: {sorted(regional_cns)!r}"
    )

    def sha1(cert):
        return hashlib.sha1(cert.public_bytes(serialization.Encoding.DER)).hexdigest()

    global_prints = {sha1(c) for c in global_certs}
    regional_prints = {sha1(c) for c in regional}
    assert regional_prints <= global_prints, (
        f"{len(regional_prints - global_prints)} certificate(s) of the {region} bundle "
        "are missing from the global bundle"
    )

    rds = ctx.client("rds")
    listed = {
        c["CertificateIdentifier"]: c["Thumbprint"].lower()
        for page in rds.get_paginator("describe_certificates").paginate()
        for c in page["Certificates"]
    }
    assert listed, "DescribeCertificates lists no certificate"
    missing = sorted(ca for ca, thumb in listed.items() if thumb not in global_prints)
    assert not missing, f"the global bundle holds no certificate with the thumbprint of {missing!r}"
    in_regional = sorted(ca for ca, thumb in listed.items() if thumb in regional_prints)
    assert in_regional, (
        f"the {region} bundle holds none of the listed CAs {sorted(listed)!r} by SHA-1 thumbprint"
    )

    absent = f"/global/{ctx.unique_name('absent-')}-bundle.pem"
    refused = _fetch(ctx, absent)
    assert _PEM_BEGIN not in refused.content, (
        f"the refusal of an absent bundle path carried a certificate: {refused.content[:120]!r}"
    )
    error = ET.fromstring(refused.content)
    got = (refused.status_code, error.tag, error.findtext("Code"), error.findtext("Message"))
    assert got == (403, "Error", "AccessDenied", "Access Denied"), (
        f"a bundle path that does not exist answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
