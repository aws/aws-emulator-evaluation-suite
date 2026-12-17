"""audit-suppression-list-item-agrees-with-describe."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "audit-suppression-list-item-agrees-with-describe"
GROUP = "audit-suppression"
SERVICES = ["iot"]

_FIELDS = ("checkName", "description", "expirationDate", "resourceIdentifier", "suppressIndefinitely")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed(iot, resource: dict) -> dict:
    """The suppressions listed for ``resource``, keyed by check name, across every page."""
    found: dict = {}
    for page in iot.get_paginator("list_audit_suppressions").paginate(
        resourceIdentifier=resource, PaginationConfig={"PageSize": 1}
    ):
        for item in page["suppressions"]:
            assert item["checkName"] not in found, f"{item['checkName']!r} listed twice for one resource"
            found[item["checkName"]] = item
    return found


def _view(record: dict) -> dict:
    return {f: record.get(f) for f in _FIELDS}


def _agree(iot, resource: dict, check_names: list) -> dict:
    """Poll until the listed items and the Describe output agree on every field; raise on timeout."""
    deadline = time.monotonic() + 60
    while True:
        listed = _listed(iot, resource)
        described = {
            n: _view(iot.describe_audit_suppression(checkName=n, resourceIdentifier=resource))
            for n in check_names
        }
        listed_views = {n: _view(listed[n]) for n in check_names if n in listed}
        if listed_views == described:
            return described
        if time.monotonic() > deadline:
            raise AssertionError(f"list items {listed_views!r} never agreed with describe {described!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For each audit suppression of one certificate, the ListAuditSuppressions item and
    DescribeAuditSuppression agree on all five fields, before and after an update."""
    iot = ctx.client("iot")
    cert = iot.create_keys_and_certificate(setAsActive=False)
    cert_id = cert["certificateId"]
    assert re.fullmatch(r"[0-9a-f]{64}", cert_id), (
        f"certificateId is not 64 lowercase hex digits: {len(cert_id)} chars"
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iot.delete_certificate(certificateId=cert_id, forceDelete=True),
            "ResourceNotFoundException",
        )
    )
    resource = {"deviceCertificateId": cert_id}

    expiring = "DEVICE_CERTIFICATE_EXPIRING_CHECK"
    key_quality = "DEVICE_CERTIFICATE_KEY_QUALITY_CHECK"
    until = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=20)).replace(microsecond=0)

    iot.create_audit_suppression(
        checkName=expiring,
        resourceIdentifier=resource,
        expirationDate=until,
        suppressIndefinitely=False,
        description="expiry warnings muted for a bench device",
        clientRequestToken=ctx.unique_name("sup-a-"),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iot.delete_audit_suppression(checkName=expiring, resourceIdentifier=resource),
            "ResourceNotFoundException",
        )
    )
    iot.create_audit_suppression(
        checkName=key_quality,
        resourceIdentifier=resource,
        suppressIndefinitely=True,
        description="key quality accepted for a bench device",
        clientRequestToken=ctx.unique_name("sup-b-"),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iot.delete_audit_suppression(checkName=key_quality, resourceIdentifier=resource),
            "ResourceNotFoundException",
        )
    )

    first = _agree(iot, resource, [expiring, key_quality])
    timed = first[expiring]
    assert timed["checkName"] == expiring, f"checkName read back {timed['checkName']!r}, set {expiring!r}"
    assert timed["resourceIdentifier"] == resource, f"resourceIdentifier read back {timed['resourceIdentifier']!r}"
    assert timed["expirationDate"] == until, f"expirationDate read back {timed['expirationDate']!r}, set {until!r}"
    assert timed["suppressIndefinitely"] is False, f"timed suppression: {timed!r}"
    assert timed["description"] == "expiry warnings muted for a bench device", f"description: {timed!r}"
    forever = first[key_quality]
    assert forever["checkName"] == key_quality, f"checkName read back {forever['checkName']!r}, set {key_quality!r}"
    assert forever["resourceIdentifier"] == resource, f"resourceIdentifier read back {forever['resourceIdentifier']!r}"
    assert forever["expirationDate"] is None, f"an indefinite suppression carries expirationDate {forever!r}"
    assert forever["suppressIndefinitely"] is True, f"indefinite suppression: {forever!r}"
    assert forever["description"] == "key quality accepted for a bench device", f"description: {forever!r}"

    later = until + datetime.timedelta(days=5)
    iot.update_audit_suppression(
        checkName=expiring,
        resourceIdentifier=resource,
        expirationDate=later,
        description="expiry warnings muted a little longer",
    )
    second = _agree(iot, resource, [expiring, key_quality])
    assert second[expiring]["checkName"] == expiring, f"checkName after the update: {second[expiring]!r}"
    assert second[expiring]["resourceIdentifier"] == resource, f"resourceIdentifier after the update: {second[expiring]!r}"
    assert second[expiring]["suppressIndefinitely"] is False, f"suppressIndefinitely after the update: {second[expiring]!r}"
    assert second[expiring]["expirationDate"] == later, (
        f"expirationDate after the update read {second[expiring]['expirationDate']!r}, set {later!r}"
    )
    assert second[expiring]["description"] == "expiry warnings muted a little longer", (
        f"description after the update: {second[expiring]!r}"
    )
    assert second[key_quality] == forever, f"the untouched suppression changed: {second[key_quality]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
