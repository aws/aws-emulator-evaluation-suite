"""verify-domain-identity-token-is-stable-and-matches-attributes."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "verify-domain-identity-token-is-stable-and-matches-attributes"
GROUP = "identity"
SERVICES = ["ses"]


def _attributes_for(ses, domain, *, budget_s=60.0):
    """The VerificationAttributes entry for ``domain``, polled until the identity is listed."""
    deadline = time.monotonic() + budget_s
    while True:
        entry = ses.get_identity_verification_attributes(Identities=[domain])[
            "VerificationAttributes"
        ].get(domain)
        if entry is not None:
            return entry
        if time.monotonic() > deadline:
            raise AssertionError(f"{domain!r} never appeared in GetIdentityVerificationAttributes")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """VerifyDomainIdentity hands back the TXT token SES then reports for the domain; asking again
    returns that same token, while a second domain gets a token of its own.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_VerifyDomainIdentity.html
    """
    ses = ctx.client("ses")
    first_domain = f"{ctx.unique_name('sim2real-vdt-').lower()}.example.com"
    other_domain = f"{ctx.unique_name('sim2real-vdo-').lower()}.example.com"

    token = ses.verify_domain_identity(Domain=first_domain)["VerificationToken"]
    ctx.on_cleanup(lambda d=first_domain: ses.delete_identity(Identity=d))
    assert isinstance(token, str) and token.strip() == token and len(token) >= 16, (
        f"VerificationToken should be a TXT-record value of at least 16 characters, got {token!r}"
    )

    entry = _attributes_for(ses, first_domain)
    assert entry.get("VerificationToken") == token, (
        f"GetIdentityVerificationAttributes reports token {entry.get('VerificationToken')!r}, "
        f"not the {token!r} VerifyDomainIdentity returned"
    )
    assert entry.get("VerificationStatus") == "Pending", (
        f"a domain with no TXT record published must be Pending, got {entry.get('VerificationStatus')!r}"
    )

    again = ses.verify_domain_identity(Domain=first_domain)["VerificationToken"]
    assert again == token, (
        f"re-verifying the same domain returned {again!r}; the outstanding token is {token!r}"
    )

    other = ses.verify_domain_identity(Domain=other_domain)["VerificationToken"]
    ctx.on_cleanup(lambda d=other_domain: ses.delete_identity(Identity=d))
    assert other != token, f"two different domains were handed the same token {token!r}"

    reread = _attributes_for(ses, first_domain)
    assert reread.get("VerificationToken") == token, (
        f"after the repeat call the reported token became {reread.get('VerificationToken')!r}, "
        f"expected {token!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
