"""update-profile-unimported-certificate-rejected."""
from __future__ import annotations

import datetime
import re
import uuid

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "update-profile-unimported-certificate-rejected"
GROUP = "as2-profiles"
SERVICES = ["transfer"]

_TAG = {"Key": "sim2real", "Value": CHECK}


def _pem_certificate(cn: str) -> str:
    """PEM of a self-signed 2048-bit RSA certificate minted for this run."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    built = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=14))
        .sign(key, hashes.SHA256())
    )
    return built.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _undo(fn, *gone: str):
    """Cleanup calling ``fn``; returns quietly only on a ``gone`` code, raises on anything else."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _code_and_message(fn) -> tuple[str, str]:
    """The refusal ``fn`` draws as ``(code, message)``; raises if ``fn`` is accepted."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted, expected a refusal: {out!r}")


def _cert(tr, ctx, prefix: str) -> str:
    label = ctx.unique_name(prefix)
    cid = tr.import_certificate(
        Usage="SIGNING", Certificate=_pem_certificate(f"{label}.example.org"),
        Description=label, Tags=[_TAG],
    )["CertificateId"]
    ctx.on_cleanup(_undo(lambda c=cid: tr.delete_certificate(CertificateId=c),
                         "ResourceNotFoundException"))
    assert re.fullmatch(r"cert-[0-9a-f]{17}", cid), f"imported certificate id {cid!r} malformed"
    return cid


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateProfile naming a well-formed certificate id that was never imported is refused and
    leaves the profile's certificates as they were; the same update naming an imported one succeeds.
    """
    tr = ctx.client("transfer")
    first = _cert(tr, ctx, "sim2real-first-")
    second = _cert(tr, ctx, "sim2real-second-")

    pid = tr.create_profile(
        As2Id=ctx.unique_name("sim2real-as2-"), ProfileType="PARTNER",
        CertificateIds=[first], Tags=[_TAG],
    )["ProfileId"]
    ctx.on_cleanup(_undo(lambda p=pid: tr.delete_profile(ProfileId=p),
                         "ResourceNotFoundException"))
    assert re.fullmatch(r"p-[0-9a-f]{17}", pid), f"profile id {pid!r} malformed"

    ghost = "cert-" + uuid.uuid4().hex[:17]
    got = _code_and_message(
        lambda: tr.update_profile(ProfileId=pid, CertificateIds=[first, ghost])
    )
    assert got == ("ResourceNotFoundException", f"Unknown certificate {ghost}"), (
        f"UpdateProfile naming a never-imported certificate answered {got!r}"
    )
    held = tr.describe_profile(ProfileId=pid)["Profile"].get("CertificateIds")
    assert held == [first], (
        f"the refused update changed CertificateIds to {len(held or [])} id(s); expected only the first"
    )

    ok = tr.update_profile(ProfileId=pid, CertificateIds=[first, second])
    assert ok["ProfileId"] == pid, f"UpdateProfile echoed {ok.get('ProfileId')!r}, not the profile"
    held = tr.describe_profile(ProfileId=pid)["Profile"].get("CertificateIds")
    assert sorted(held or []) == sorted([first, second]), (
        f"the legal update left {len(held or [])} certificate id(s); expected the two imported"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
