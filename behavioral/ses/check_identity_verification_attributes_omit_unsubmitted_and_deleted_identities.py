"""identity-verification-attributes-omit-unsubmitted-and-deleted-identities."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "identity-verification-attributes-omit-unsubmitted-and-deleted-identities"
GROUP = "identity"
SERVICES = ["ses"]


def _keys_until(ses, identities, wanted, *, budget_s=60.0):
    """The map keys GetIdentityVerificationAttributes returns, polled until they equal ``wanted``."""
    deadline = time.monotonic() + budget_s
    while True:
        keys = set(ses.get_identity_verification_attributes(Identities=identities)[
            "VerificationAttributes"
        ])
        if keys == wanted:
            return keys
        if time.monotonic() > deadline:
            raise AssertionError(
                f"GetIdentityVerificationAttributes kept returning keys {sorted(keys)!r}, "
                f"expected {sorted(wanted)!r}"
            )
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """In one request naming several identities, only the one submitted for verification gets an
    entry; names never submitted are left out, and so is the submitted one once it is deleted.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_GetIdentityVerificationAttributes.html
    """
    ses = ctx.client("ses")
    submitted = f"{ctx.unique_name('sim2real-gva-').lower()}.example.com"
    unsubmitted_domain = f"{ctx.unique_name('sim2real-gvn-').lower()}.example.com"
    unsubmitted_address = f"{ctx.unique_name('sim2real-gve-').lower()}@example.com"
    asked = [submitted, unsubmitted_domain, unsubmitted_address]

    ses.verify_domain_identity(Domain=submitted)
    ctx.on_cleanup(lambda d=submitted: ses.delete_identity(Identity=d))

    _keys_until(ses, asked, {submitted})
    attrs = ses.get_identity_verification_attributes(Identities=asked)["VerificationAttributes"]
    assert set(attrs) == {submitted}, (
        f"only the submitted domain may be keyed, got {sorted(attrs)!r}"
    )
    assert attrs[submitted].get("VerificationStatus") == "Pending", (
        f"the submitted domain should read Pending, got {attrs[submitted]!r}"
    )

    ses.delete_identity(Identity=submitted)
    _keys_until(ses, asked, set())

    pages = ses.get_paginator("list_identities").paginate(IdentityType="Domain")
    listed = {i for page in pages for i in page["Identities"]}
    assert submitted not in listed, f"deleted domain {submitted!r} is still in ListIdentities"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
