"""certificate-describe-filters-select-by-id-and-by-arn."""
from __future__ import annotations

import datetime
import re

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "certificate-describe-filters-select-by-id-and-by-arn"
GROUP = "certificates"
SERVICES = ["dms"]


def _pem(cn: str) -> str:
    """A throwaway self-signed certificate, valid for a year from an hour ago."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _ids(dms, filters: list[dict]) -> list[str]:
    """Every CertificateIdentifier a filtered describe returns, following the Marker."""
    out: list[str] = []
    kwargs = {"Filters": filters} if filters else {}
    for page in dms.get_paginator("describe_certificates").paginate(**kwargs):
        out.extend(c["CertificateIdentifier"] for c in page["Certificates"])
    return out


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeCertificates narrows to exactly the certificates a certificate-id or
    certificate-arn filter names, one value or several, and an unfiltered listing holds both;
    id and ARN filters together select only a certificate both name, else none.

    Reference: https://docs.aws.amazon.com/dms/latest/APIReference/API_DescribeCertificates.html
    """
    dms = ctx.client("dms")
    first = ctx.unique_name("sim2real-certa-")
    second = ctx.unique_name("sim2real-certb-")
    arns: dict[str, str] = {}
    for ident in (first, second):
        arn = dms.import_certificate(
            CertificateIdentifier=ident,
            CertificatePem=_pem(f"{ident}.example.org"),
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["Certificate"]["CertificateArn"]
        ctx.on_cleanup(
            _teardown(lambda a=arn: dms.delete_certificate(CertificateArn=a), "ResourceNotFoundFault")
        )
        assert re.fullmatch(r"arn:aws[a-z-]*:dms:[a-z0-9-]+:\d{12}:cert:[A-Z0-9]+", arn), (
            f"ImportCertificate returned an ARN of unexpected shape: {arn!r}"
        )
        arns[ident] = arn
    assert arns[first] != arns[second], "two imports were given the same ARN"

    by_id = _ids(dms, [{"Name": "certificate-id", "Values": [first]}])
    assert by_id == [first], f"certificate-id={first!r} returned {by_id!r}"

    by_arn = _ids(dms, [{"Name": "certificate-arn", "Values": [arns[second]]}])
    assert by_arn == [second], f"certificate-arn of the second certificate returned {by_arn!r}"

    both = _ids(dms, [{"Name": "certificate-id", "Values": [first, second]}])
    assert sorted(both) == sorted([first, second]), f"two certificate-id values returned {both!r}"

    both_arns = _ids(dms, [{"Name": "certificate-arn", "Values": [arns[first], arns[second]]}])
    assert sorted(both_arns) == sorted([first, second]), (
        f"two certificate-arn values returned {both_arns!r}"
    )

    unfiltered = _ids(dms, [])
    own = sorted(i for i in unfiltered if i in arns)
    assert own == sorted([first, second]), f"an unfiltered listing held {own!r} of the two"

    crossed = dms.describe_certificates(
        Filters=[
            {"Name": "certificate-id", "Values": [first]},
            {"Name": "certificate-arn", "Values": [arns[first]]},
        ]
    )["Certificates"]
    assert [c["CertificateArn"] for c in crossed] == [arns[first]], (
        f"matching id and ARN filters together returned {len(crossed)} certificates"
    )

    conflicting = _error(
        lambda: dms.describe_certificates(
            Filters=[
                {"Name": "certificate-id", "Values": [first]},
                {"Name": "certificate-arn", "Values": [arns[second]]},
            ]
        )
    )
    assert conflicting == (
        "ResourceNotFoundFault",
        "No Certificates found matching provided filters",
    ), f"one certificate's id beside the other's ARN gave {conflicting!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
