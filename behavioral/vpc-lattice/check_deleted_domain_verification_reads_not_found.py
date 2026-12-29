"""deleted-domain-verification-reads-not-found."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'deleted-domain-verification-reads-not-found'
GROUP = 'domain-verification-lifecycle'
SERVICES = ['vpc-lattice']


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


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap if left is None else max(5.0, min(cap, left - 60)))


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success fails, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _listed_ids(vl) -> set[str]:
    ids = set()
    for page in vl.get_paginator("list_domain_verifications").paginate():
        ids.update(d["id"] for d in page["items"])
    return ids


def _until_listing(ctx, vl, want_present: bool, dv_id: str) -> set[str]:
    """Poll ListDomainVerifications until ``dv_id`` is (or is not) in it, or the deadline passes."""
    until = _deadline(ctx, 60.0)
    while True:
        ids = _listed_ids(vl)
        if (dv_id in ids) == want_present or time.monotonic() > until:
            return ids
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A started domain verification reads PENDING with the TXT record it was issued; after
    DeleteDomainVerification, GetDomainVerification and a second delete fail with
    ResourceNotFoundException and the listing drops it.
    """
    vl = ctx.client("vpc-lattice")
    domain = f"{ctx.unique_name('sim2real-dv-')}.example.com"

    started = vl.start_domain_verification(domainName=domain, tags={"sim2real": CHECK})
    dv_id = started["id"]
    ctx.on_cleanup(_teardown(
        lambda i=dv_id: vl.delete_domain_verification(domainVerificationIdentifier=i),
        "ResourceNotFoundException"))
    assert re.fullmatch(r"dv-[0-9a-fA-F]{17}", dv_id), (
        f"StartDomainVerification answered id {dv_id!r}, expected dv- and 17 hex digits"
    )
    arn = f"arn:aws:vpc-lattice:{ctx.region}:{ctx.account}:domainverification/{dv_id}"
    assert started["arn"] == arn, (
        f"StartDomainVerification answered ARN {started['arn']!r}, expected {arn!r}"
    )
    assert started["domainName"] == domain and started["status"] == "PENDING", (
        f"StartDomainVerification answered domain {started['domainName']!r} status "
        f"{started['status']!r}, expected the requested domain and PENDING"
    )
    txt = started.get("txtMethodConfig") or {}
    assert txt.get("name") and txt.get("value"), (
        f"StartDomainVerification issued TXT config with keys {sorted(txt)!r}"
    )

    held = vl.get_domain_verification(domainVerificationIdentifier=started["arn"])
    assert (held["id"], held["domainName"], held["txtMethodConfig"]) == (dv_id, domain, txt), (
        f"GetDomainVerification by ARN reads domain {held['domainName']!r} and a TXT config "
        f"equal to the issued one: {held['txtMethodConfig'] == txt}"
    )
    labels = vl.list_tags_for_resource(resourceArn=started["arn"])["tags"]
    assert labels == {"sim2real": CHECK}, f"ListTagsForResource reads tags {labels!r}"

    listed = _until_listing(ctx, vl, True, dv_id)
    assert dv_id in listed, "ListDomainVerifications never listed the started verification"

    vl.delete_domain_verification(domainVerificationIdentifier=dv_id)

    expected = ("ResourceNotFoundException", f"DomainVerification {dv_id} cannot be found.")
    until = _deadline(ctx, 60.0)
    while True:
        try:
            lingering = vl.get_domain_verification(domainVerificationIdentifier=dv_id)
        except ClientError as exc:
            read = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        assert time.monotonic() < until, (
            f"GetDomainVerification still reads the deleted one in status {lingering['status']!r}"
        )
        time.sleep(2)
    assert read == expected, (
        f"GetDomainVerification after the delete raised {read!r}, expected {expected!r}"
    )

    again = _refusal(lambda: vl.delete_domain_verification(domainVerificationIdentifier=dv_id))
    refused = ("ResourceNotFoundException", f"CustomDomainVerification {dv_id} not found")
    assert again == refused, f"a second delete raised {again!r}, expected {refused!r}"

    gone = _until_listing(ctx, vl, False, dv_id)
    assert dv_id not in gone, "ListDomainVerifications still lists the deleted verification"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
