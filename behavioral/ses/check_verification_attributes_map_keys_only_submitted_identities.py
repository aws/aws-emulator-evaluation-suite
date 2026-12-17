"""verification-attributes-map-keys-only-submitted-identities."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags

CHECK = "verification-attributes-map-keys-only-submitted-identities"
GROUP = "identity"
SERVICES = ["ses"]


def _attributes(ses, names: list) -> dict:
    return ses.get_identity_verification_attributes(Identities=names)["VerificationAttributes"]


def _converge(read, want_keys: set, budget_s: float = 60.0) -> dict:
    """Re-read the verification map until its keys are ``want_keys``; raise with the last map."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if set(got) == want_keys:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the verification map never settled on keys {sorted(want_keys)!r}; last {got!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetIdentityVerificationAttributes answers a map keyed by each submitted identity, each entry
    with a VerificationStatus and, for a domain only, the token VerifyDomainIdentity issued; an
    identity never submitted, or since deleted, has no key.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_GetIdentityVerificationAttributes.html
    """
    ses = ctx.client("ses")
    stem = ctx.unique_name("sim2real-vattr-").lower()
    domain = f"{stem}.example.com"
    address = f"{stem}@example.com"
    never = f"{stem}-never.example.com"

    issued = ses.verify_domain_identity(Domain=domain)["VerificationToken"]
    ctx.on_cleanup(lambda d=domain: ses.delete_identity(Identity=d))
    assert isinstance(issued, str) and re.fullmatch(r"[A-Za-z0-9+/]{43}=", issued), (
        f"the TXT record value VerifyDomainIdentity issues is 32 bytes in base64; got {issued!r}"
    )
    ses.verify_email_identity(EmailAddress=address)
    ctx.on_cleanup(lambda a=address: ses.delete_identity(Identity=a))

    asked = [domain, address, never]
    attrs = _converge(lambda: _attributes(ses, asked), {domain, address})
    assert attrs[domain] == {"VerificationStatus": "Pending", "VerificationToken": issued}, (
        f"the domain entry must be Pending with the token VerifyDomainIdentity issued; "
        f"got {attrs[domain]!r}"
    )
    assert attrs[address] == {"VerificationStatus": "Pending"}, (
        f"the address entry must be Pending with no token; got {attrs[address]!r}"
    )

    # The map is keyed by identity, not by position: the same question asked in another order and
    # alone gives the same entries.
    alone = _attributes(ses, [address])
    assert alone == {address: attrs[address]}, f"asking for the address alone gave {alone!r}"
    reordered = _attributes(ses, [never, address, domain])
    assert reordered == attrs, f"reordering the request changed the map: {reordered!r} vs {attrs!r}"

    ses.delete_identity(Identity=address)
    after = _converge(lambda: _attributes(ses, asked), {domain})
    assert after[domain] == attrs[domain], (
        f"deleting the address changed the domain's entry from {attrs[domain]!r} to {after[domain]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
