"""list-certificates-item-agrees-with-describe-certificate."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "list-certificates-item-agrees-with-describe-certificate"
GROUP = "relation"
SERVICES = ["iot"]

_FIELDS = ("certificateArn", "certificateId", "creationDate", "status")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retire(iot, cert_id: str) -> None:
    """Deactivate the certificate, then delete it (an ACTIVE certificate cannot be deleted)."""
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    iot.delete_certificate(certificateId=cert_id)


def _self_signed_pem(common_name: str) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _listed(iot, ids: set[str]) -> dict[str, dict]:
    """The ListCertificates items for ``ids``, reading every page."""
    found: dict[str, dict] = {}
    for page in iot.get_paginator("list_certificates").paginate(PaginationConfig={"PageSize": 250}):
        for item in page.get("certificates", []):
            if item["certificateId"] in ids:
                found[item["certificateId"]] = item
    return found


def _await_listed(iot, want: dict[str, str], budget_s: float = 90.0) -> dict[str, dict]:
    """Poll ListCertificates until every id in ``want`` is listed with the wanted status."""
    deadline = time.monotonic() + budget_s
    while True:
        found = _listed(iot, set(want))
        if all(cid in found and found[cid]["status"] == st for cid, st in want.items()):
            return found
        if time.monotonic() > deadline:
            seen = {cid: item["status"] for cid, item in found.items()}
            raise AssertionError(f"listed statuses were {seen!r} for {len(want)} certificates, wanted {sorted(want.values())!r}")
        time.sleep(2)


def _assert_agree(iot, item: dict, label: str, mode: str) -> None:
    """The list item and DescribeCertificate agree; only DescribeCertificate carries the mode."""
    described = iot.describe_certificate(certificateId=item["certificateId"])["certificateDescription"]
    for field in _FIELDS:
        assert item[field] == described[field], (
            f"{label}: ListCertificates {field}={item[field]!r} but DescribeCertificate {field}={described[field]!r}"
        )
    assert described["certificateMode"] == mode, (
        f"{label}: DescribeCertificate certificateMode={described['certificateMode']!r}, expected {mode!r}"
    )
    assert sorted(item) == sorted(_FIELDS), f"{label}: the ListCertificates item carried {sorted(item)!r}"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A ListCertificates item matches DescribeCertificate on ARN, id, creation date and status, before
    and after a status change; only DescribeCertificate carries the mode (DEFAULT generated, SNI_ONLY CA-less).

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_ListCertificates.html
    """
    iot = ctx.client("iot")

    generated = iot.create_keys_and_certificate(setAsActive=True)
    gen_id = generated["certificateId"]
    ctx.on_cleanup(_teardown(lambda: _retire(iot, gen_id), "ResourceNotFoundException"))

    pem = _self_signed_pem(ctx.unique_name("sim2real-certrel-"))
    registered = iot.register_certificate_without_ca(certificatePem=pem, status="INACTIVE")
    reg_id = registered["certificateId"]
    ctx.on_cleanup(_teardown(lambda: _retire(iot, reg_id), "ResourceNotFoundException"))

    found = _await_listed(iot, {gen_id: "ACTIVE", reg_id: "INACTIVE"})
    gen_item, reg_item = found[gen_id], found[reg_id]
    assert gen_item["certificateArn"] == generated["certificateArn"], "the generated certificate's listed ARN differs from the create response"
    assert reg_item["certificateArn"] == registered["certificateArn"], "the registered certificate's listed ARN differs from the register response"
    assert isinstance(gen_item["creationDate"], datetime.datetime), f"creationDate was {gen_item['creationDate']!r}"
    _assert_agree(iot, gen_item, "generated", "DEFAULT")
    _assert_agree(iot, reg_item, "registered", "SNI_ONLY")

    iot.update_certificate(certificateId=reg_id, newStatus="ACTIVE")
    iot.update_certificate(certificateId=gen_id, newStatus="INACTIVE")
    found = _await_listed(iot, {gen_id: "INACTIVE", reg_id: "ACTIVE"})
    _assert_agree(iot, found[gen_id], "generated after deactivation", "DEFAULT")
    _assert_agree(iot, found[reg_id], "registered after activation", "SNI_ONLY")
    assert found[reg_id]["creationDate"] == reg_item["creationDate"], (
        "a status change moved the registered certificate's listed creationDate"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
