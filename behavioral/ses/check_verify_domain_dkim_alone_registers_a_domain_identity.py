"""verify-domain-dkim-alone-registers-a-domain-identity."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags

CHECK = "verify-domain-dkim-alone-registers-a-domain-identity"
GROUP = "identity"
SERVICES = ["ses"]


def _domains(ses) -> set:
    """Every domain identity in the Region, across all pages."""
    found = set()
    for page in ses.get_paginator("list_identities").paginate(
        IdentityType="Domain", PaginationConfig={"PageSize": 1000}
    ):
        found.update(page["Identities"])
    return found


def _until(read, ok, what: str, budget_s: float = 60.0):
    """Re-read until ``ok(value)`` holds; raise naming the last value once the budget is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s}s; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """VerifyDomainDkim on a domain never passed to VerifyDomainIdentity returns its DkimTokens and
    adds a Pending domain identity, whose DKIM attributes carry those tokens and whose verification
    token a later VerifyDomainIdentity returns unchanged.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_VerifyDomainDkim.html
    """
    ses = ctx.client("ses")
    domain = f"{ctx.unique_name('sim2real-dkimonly-').lower()}.example.org"
    bystander = f"{ctx.unique_name('sim2real-dkimnone-').lower()}.example.org"

    tokens = ses.verify_domain_dkim(Domain=domain)["DkimTokens"]
    ctx.on_cleanup(lambda d=domain: ses.delete_identity(Identity=d))
    assert len(tokens) == 3 and len(set(tokens)) == 3, (
        f"VerifyDomainDkim returned {len(tokens)} token(s), {len(set(tokens))} distinct; expected 3"
    )
    assert all(isinstance(t, str) and t.isalnum() for t in tokens), (
        f"each DKIM token labels a CNAME record and must be alphanumeric; got {tokens!r}"
    )

    listed = _until(lambda: _domains(ses), lambda s: domain in s, "the DKIM-only domain being listed")
    assert bystander not in listed, f"a domain never submitted, {bystander!r}, appears in ListIdentities"

    dkim = ses.get_identity_dkim_attributes(Identities=[domain, bystander])["DkimAttributes"]
    assert set(dkim) == {domain}, f"DKIM attributes are keyed by {sorted(dkim)!r}, expected only {domain!r}"
    assert sorted(dkim[domain]["DkimTokens"]) == sorted(tokens), (
        f"GetIdentityDkimAttributes tokens {dkim[domain]['DkimTokens']!r} differ from {tokens!r}"
    )
    assert dkim[domain]["DkimEnabled"] is True, (
        f"a domain added through VerifyDomainDkim must have DKIM enabled; got {dkim[domain]!r}"
    )
    assert dkim[domain]["DkimVerificationStatus"] == "Pending", (
        f"no CNAME records exist for {domain!r}, so DKIM status must be Pending; got {dkim[domain]!r}"
    )

    verification = ses.get_identity_verification_attributes(Identities=[domain, bystander])[
        "VerificationAttributes"
    ]
    assert set(verification) == {domain}, (
        f"verification attributes are keyed by {sorted(verification)!r}, expected only {domain!r}"
    )
    entry = verification[domain]
    assert entry["VerificationStatus"] == "Pending", (
        f"the DKIM-only domain has no TXT record, so its status must be Pending; got {entry!r}"
    )
    minted = entry.get("VerificationToken")
    assert isinstance(minted, str) and re.fullmatch(r"[A-Za-z0-9+/]{43}=", minted), (
        f"the DKIM-only domain's VerificationToken must be 32 bytes in base64; got {entry!r}"
    )
    assert minted not in tokens, f"the verification token {minted!r} repeats a DKIM token {tokens!r}"

    # Verifying the identity afterwards adopts the identity DKIM already registered.
    again = ses.verify_domain_identity(Domain=domain)["VerificationToken"]
    assert again == minted, (
        f"VerifyDomainIdentity minted a new token {again!r} instead of the one the DKIM-only "
        f"identity already holds, {minted!r}"
    )

    ses.delete_identity(Identity=domain)
    _until(lambda: _domains(ses), lambda s: domain not in s, "the deleted domain leaving the list")
    _until(
        lambda: ses.get_identity_dkim_attributes(Identities=[domain])["DkimAttributes"],
        lambda attrs: attrs == {},
        "GetIdentityDkimAttributes dropping the deleted domain",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
