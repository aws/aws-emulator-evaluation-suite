"""default-mode-ca-without-verification-certificate-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "default-mode-ca-without-verification-certificate-rejected"
GROUP = "certificates"
SERVICES = ["iot"]

_EXPECTED = (
    "InvalidRequestException",
    "Need to provide verification certificate for registering CA Certificates in DEFAULT mode",
)


def _ca(common_name: str):
    """A new self-signed CA: its PEM and the SHA-256 of its DER, which AWS IoT uses as the id."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode(), cert.fingerprint(hashes.SHA256()).hex()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _listed_ids(iot) -> set:
    ids = set()
    marker = None
    while True:
        kwargs = {"pageSize": 250}
        if marker:
            kwargs["marker"] = marker
        page = iot.list_ca_certificates(**kwargs)
        ids.update(c["certificateId"] for c in page["certificates"])
        marker = page.get("nextMarker")
        if not marker:
            return ids


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RegisterCACertificate in DEFAULT mode with no verificationCertificate is refused and leaves no
    CA behind, while the same PEM in SNI_ONLY mode registers under its SHA-256 fingerprint.
    """
    iot = ctx.client("iot")
    pem, fingerprint = _ca(ctx.unique_name("sim2real-ca-"))
    tagset = [{"Key": "sim2real", "Value": CHECK}]

    # A wrongly accepted registration would otherwise leak under the computed id.
    ctx.on_cleanup(_teardown(
        lambda: iot.delete_ca_certificate(certificateId=fingerprint), "ResourceNotFoundException"
    ))
    refused = _error(lambda: iot.register_ca_certificate(
        caCertificate=pem, certificateMode="DEFAULT", setAsActive=False, tags=tagset,
    ))
    assert refused == _EXPECTED, f"DEFAULT mode without a verification certificate gave {refused!r}"

    code, message = _error(lambda: iot.describe_ca_certificate(certificateId=fingerprint))
    assert (code, message) == ("ResourceNotFoundException", "Requested CA Certificate does not exist."), (
        f"after the refusal, describe by the PEM's fingerprint gave {(code, message)!r}"
    )
    assert fingerprint not in _listed_ids(iot), "the refused CA appears in ListCACertificates"

    reg = iot.register_ca_certificate(
        caCertificate=pem, certificateMode="SNI_ONLY", setAsActive=False, tags=tagset,
    )
    assert reg["certificateId"] == fingerprint, (
        f"SNI_ONLY registration id {reg['certificateId']!r} is not the PEM's SHA-256 {fingerprint!r}"
    )
    deadline = time.monotonic() + 60
    listed = _listed_ids(iot)
    while fingerprint not in listed and time.monotonic() < deadline:
        time.sleep(2)
        listed = _listed_ids(iot)
    assert fingerprint in listed, "the SNI_ONLY registration never appeared in ListCACertificates"
    mode = iot.describe_ca_certificate(certificateId=fingerprint)["certificateDescription"]["certificateMode"]
    assert mode == "SNI_ONLY", f"the registered CA reads back certificateMode {mode!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
