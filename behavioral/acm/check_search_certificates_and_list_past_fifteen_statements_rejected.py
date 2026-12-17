"""search-certificates-and-list-past-fifteen-statements-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.config import Config
from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "search-certificates-and-list-past-fifteen-statements-rejected"
GROUP = "search"
SERVICES = ["acm"]

_AND_MAX = 15


def _pem_pair(cn: str) -> tuple[bytes, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    dn = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issued = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=15)
    cert = (
        x509.CertificateBuilder()
        .subject_name(dn)
        .issuer_name(dn)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(issued)
        .not_valid_after(issued + datetime.timedelta(days=20))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM), key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the search was expected to be refused but answered {answer!r}")


def _undo_import(acm, arn: str):
    def undo() -> None:
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An And statement takes at most 15 member statements: 15 still filter to the matching
    certificate, and a 16th makes SearchCertificates refuse the request with ValidationException.
    """
    acm = ctx.client("acm")
    unchecked = ctx.client("acm", config=Config(parameter_validation=False))
    cn = f"{ctx.unique_name('sim2real-and-')}.example.com"
    cert_pem, key_pem = _pem_pair(cn)
    arn = acm.import_certificate(
        Certificate=cert_pem, PrivateKey=key_pem, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["CertificateArn"]
    ctx.on_cleanup(_undo_import(acm, arn))

    # Member statements that each hold for the certificate: its ARN, then its common name.
    by_arn = {"Filter": {"CertificateArn": arn}}
    by_cn = {
        "Filter": {
            "X509AttributeFilter": {
                "Subject": {"CommonName": {"Value": cn, "ComparisonOperator": "EQUALS"}}
            }
        }
    }
    members = [by_arn] + [by_cn] * (_AND_MAX - 1)

    deadline = time.monotonic() + 120
    found = acm.search_certificates(FilterStatement=by_arn)["Results"]
    while not found:
        assert time.monotonic() < deadline, "the imported certificate was not indexed in 120 s"
        time.sleep(2)
        found = acm.search_certificates(FilterStatement=by_arn)["Results"]

    at_limit = acm.search_certificates(FilterStatement={"And": members})["Results"]
    got = [r["CertificateArn"] == arn for r in at_limit]
    assert got == [True], f"an And of {_AND_MAX} statements matched {got!r}, expected only the own"

    code, message = _refused(
        lambda: unchecked.search_certificates(FilterStatement={"And": members + [by_cn]})
    )
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value of the input at 'filterStatement.and' failed to "
        f"satisfy constraint: Member must have length less than or equal to {_AND_MAX}",
    ), f"an And of {_AND_MAX + 1} statements gave {code!r}: {message!r}"

    # The bound is on the list's length, not its contents: nesting the extra statement one
    # level down keeps every list at 15 or fewer, and the search serves again.
    nested = members[:-1] + [{"And": [by_cn, by_cn]}]
    served = acm.search_certificates(FilterStatement={"And": nested})["Results"]
    assert [r["CertificateArn"] for r in served] == [arn], (
        f"the same 16 statements nested to stay within {_AND_MAX} returned "
        f"{len(served)} result(s), expected only the own certificate"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
