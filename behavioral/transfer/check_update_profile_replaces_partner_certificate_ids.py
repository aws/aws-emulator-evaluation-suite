"""update-profile-replaces-partner-certificate-ids."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "update-profile-replaces-partner-certificate-ids"
GROUP = "as2-profiles"
SERVICES = ["transfer"]

_CERT_ID = re.compile(r"^cert-[0-9a-f]{17}$")
_PROFILE_ID = re.compile(r"^p-[0-9a-f]{17}$")


def _self_signed_pem(common_name: str) -> str:
    """A fresh 2048-bit RSA self-signed certificate, PEM-encoded (AS2 needs 2048 to 4096 bits)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _import(tr, name: str, usage: str) -> str:
    resp = tr.import_certificate(
        Usage=usage,
        Certificate=_self_signed_pem(f"{name}.example.com"),
        Description=name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    return resp["CertificateId"]


def _partner_ids(tr) -> dict:
    """ProfileId -> As2Id over every PARTNER profile, every page read."""
    seen: dict = {}
    for page in tr.get_paginator("list_profiles").paginate(ProfileType="PARTNER"):
        for p in page["Profiles"]:
            seen[p["ProfileId"]] = p.get("As2Id")
    return seen


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """UpdateProfile replaces a partner profile's certificate set, as a later DescribeProfile reads,
    keeps its AS2 id, type and tags, lists it under PARTNER, and refuses an update once deleted.
    """
    tr = ctx.client("transfer")
    as2_id = ctx.unique_name("sim2real-partner-")

    signing = _import(tr, ctx.unique_name("sim2real-sign-"), "SIGNING")
    ctx.on_cleanup(_teardown(lambda c=signing: tr.delete_certificate(CertificateId=c),
                             "ResourceNotFoundException"))
    assert _CERT_ID.match(signing), f"ImportCertificate returned id {signing!r}, not cert-<17 hex>"
    encryption = _import(tr, ctx.unique_name("sim2real-enc-"), "ENCRYPTION")
    ctx.on_cleanup(_teardown(lambda c=encryption: tr.delete_certificate(CertificateId=c),
                             "ResourceNotFoundException"))
    assert _CERT_ID.match(encryption), f"ImportCertificate returned id {encryption!r}"
    assert signing != encryption, "two imports returned the same CertificateId"

    pid = tr.create_profile(
        As2Id=as2_id, ProfileType="PARTNER", CertificateIds=[signing],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ProfileId"]
    ctx.on_cleanup(_teardown(lambda p=pid: tr.delete_profile(ProfileId=p),
                             "ResourceNotFoundException"))
    assert _PROFILE_ID.match(pid), f"CreateProfile returned id {pid!r}, not p-<17 hex>"

    upd = tr.update_profile(ProfileId=pid, CertificateIds=[encryption])
    assert upd["ProfileId"] == pid, f"UpdateProfile echoed {upd.get('ProfileId')!r}, not the profile"

    prof = tr.describe_profile(ProfileId=pid)["Profile"]
    assert prof["CertificateIds"] == [encryption], (
        f"after replacing the set, CertificateIds read {prof.get('CertificateIds')!r}, "
        "expected only the encryption certificate"
    )
    assert prof["As2Id"] == as2_id, f"As2Id changed to {prof.get('As2Id')!r} by UpdateProfile"
    assert prof["ProfileType"] == "PARTNER", f"ProfileType read {prof.get('ProfileType')!r}"
    assert {"Key": "sim2real", "Value": CHECK} in prof.get("Tags", []), (
        f"UpdateProfile dropped the profile's tags: {prof.get('Tags')!r}"
    )
    arn_re = rf"^arn:[^:]+:transfer:{re.escape(ctx.region)}:{ctx.account}:profile/{pid}$"
    assert re.match(arn_re, prof["Arn"]), "profile Arn does not name this region, account and id"

    upd = tr.update_profile(ProfileId=pid, CertificateIds=[signing, encryption])
    assert upd["ProfileId"] == pid, f"second UpdateProfile echoed {upd.get('ProfileId')!r}"
    prof = tr.describe_profile(ProfileId=pid)["Profile"]
    assert sorted(prof["CertificateIds"]) == sorted([signing, encryption]), (
        f"after naming both certificates, CertificateIds read {len(prof.get('CertificateIds', []))} "
        "id(s), expected exactly the two imported"
    )

    deadline = time.monotonic() + max(10.0, min(60.0, ctx.time_left() - 60))
    while True:
        listed = _partner_ids(tr)
        if pid in listed or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert listed.get(pid) == as2_id, (
        f"ListProfiles(PARTNER) lists the profile with As2Id {listed.get(pid)!r}, expected its own"
    )

    tr.delete_profile(ProfileId=pid)
    got = _refusal(lambda: tr.describe_profile(ProfileId=pid))
    assert got == ("ResourceNotFoundException", "Unknown profile"), (
        f"DescribeProfile after delete answered {got!r}"
    )
    got = _refusal(lambda: tr.update_profile(ProfileId=pid, CertificateIds=[signing]))
    assert got == ("ResourceNotFoundException", "Unknown profile"), (
        f"UpdateProfile on the deleted profile answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
