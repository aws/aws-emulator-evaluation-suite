"""list-audit-suppressions-single-item-pages-concatenate-to-full-list."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-audit-suppressions-single-item-pages-concatenate-to-full-list"
GROUP = "pagination"
SERVICES = ["iot"]

# Audit checks whose resource is a device certificate, so one certificate carries all three.
_CERT_CHECKS = (
    "DEVICE_CERTIFICATE_EXPIRING_CHECK",
    "DEVICE_CERTIFICATE_KEY_QUALITY_CHECK",
    "REVOKED_DEVICE_CERTIFICATE_STILL_ACTIVE_CHECK",
)


def _gone_ok(undo, *codes: str):
    """A cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _remove_certificate(iot, cert_id: str) -> None:
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    iot.delete_certificate(certificateId=cert_id, forceDelete=True)


def _walk(iot, resource: dict, page_size: int | None) -> list[list[str]]:
    """The check names on each page of ListAuditSuppressions for ``resource``."""
    pages, token = [], None
    for _ in range(20):
        kwargs = {"resourceIdentifier": resource}
        if page_size:
            kwargs["maxResults"] = page_size
        if token:
            kwargs["nextToken"] = token
        page = iot.list_audit_suppressions(**kwargs)
        pages.append([s["checkName"] for s in page["suppressions"]])
        token = page.get("nextToken")
        if not token:
            return pages
    raise AssertionError(f"ListAuditSuppressions still paging after 20 pages: {pages!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListAuditSuppressions paged one item at a time yields pages whose concatenation is exactly
    the unpaged list for the resource: every suppression once, none repeated, none dropped.
    """
    iot = ctx.client("iot")
    cert_id = iot.create_keys_and_certificate(setAsActive=False)["certificateId"]
    ctx.on_cleanup(_gone_ok(lambda c=cert_id: _remove_certificate(iot, c),
                            "ResourceNotFoundException"))
    resource = {"deviceCertificateId": cert_id}

    for check_name in _CERT_CHECKS:
        iot.create_audit_suppression(
            checkName=check_name,
            resourceIdentifier=resource,
            suppressIndefinitely=True,
            description="paging subject",
            clientRequestToken=ctx.unique_name("sim2real-sup-"),
        )
        ctx.on_cleanup(_gone_ok(
            lambda c=check_name, r=resource: iot.delete_audit_suppression(
                checkName=c, resourceIdentifier=r),
            "ResourceNotFoundException"))

    want = sorted(_CERT_CHECKS)
    deadline = time.monotonic() + 60
    while True:
        full = [n for page in _walk(iot, resource, None) for n in page]
        if sorted(full) == want or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert sorted(full) == want, f"the unpaged list for the certificate is {full!r}, expected {want!r}"

    pages = _walk(iot, resource, 1)
    sizes = [len(p) for p in pages]
    assert all(s <= 1 for s in sizes), f"maxResults=1 returned pages of sizes {sizes!r}"
    flat = [n for page in pages for n in page]
    assert len(flat) == len(set(flat)), f"a suppression appeared on two pages: {pages!r}"
    assert sorted(flat) == sorted(full), (
        f"single-item pages concatenate to {flat!r}, the unpaged list is {full!r}"
    )
    assert sum(1 for s in sizes if s) == len(_CERT_CHECKS), (
        f"expected {len(_CERT_CHECKS)} non-empty pages, got sizes {sizes!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
