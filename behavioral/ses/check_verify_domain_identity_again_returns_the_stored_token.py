"""verify-domain-identity-again-returns-the-stored-token."""
from __future__ import annotations

import base64
import binascii
import time

from behavioral_harness import tags

CHECK = "verify-domain-identity-again-returns-the-stored-token"
GROUP = "identity"
SERVICES = ["ses"]


def _listed_domains(ses, domain: str, budget_s: float = 60.0) -> list[str]:
    """The Domain identities equal to ``domain`` ignoring case, polled until at least one lists."""
    deadline = time.monotonic() + budget_s
    while True:
        found = [
            ident
            for page in ses.get_paginator("list_identities").paginate(IdentityType="Domain")
            for ident in page["Identities"]
            if ident.lower() == domain
        ]
        if found or time.monotonic() > deadline:
            return found
        time.sleep(2)


def _attributes_once_gone(ses, domain: str, budget_s: float = 60.0) -> dict:
    """GetIdentityVerificationAttributes for ``domain`` once it no longer reports it."""
    deadline = time.monotonic() + budget_s
    while True:
        attrs = ses.get_identity_verification_attributes(Identities=[domain])
        if domain not in attrs["VerificationAttributes"]:
            return attrs["VerificationAttributes"]
        if time.monotonic() > deadline:
            raise AssertionError(f"{domain!r} still has verification attributes after delete")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Calling VerifyDomainIdentity again, in upper case, or after DeleteIdentity returns the same
    VerificationToken and keeps one lower-case identity, while another domain gets its own token.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_VerifyDomainIdentity.html
    """
    ses = ctx.client("ses")
    domain = ctx.unique_name("sim2real-vd-") + ".example.com"

    token = ses.verify_domain_identity(Domain=domain)["VerificationToken"]
    ctx.on_cleanup(lambda: ses.delete_identity(Identity=domain))
    try:
        raw = base64.b64decode(token, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise AssertionError(f"VerificationToken {token!r} is not base64: {exc}") from exc
    assert len(raw) == 32, f"VerificationToken decodes to {len(raw)} bytes, expected 32"

    other = ctx.unique_name("sim2real-vo-") + ".example.net"
    distinct = ses.verify_domain_identity(Domain=other)["VerificationToken"]
    ctx.on_cleanup(lambda: ses.delete_identity(Identity=other))
    assert distinct != token, "an unrelated domain was given the same VerificationToken"

    again = ses.verify_domain_identity(Domain=domain)["VerificationToken"]
    assert again == token, f"a second VerifyDomainIdentity minted {again!r}, not {token!r}"

    upper = domain.upper()
    shouted = ses.verify_domain_identity(Domain=upper)["VerificationToken"]
    ctx.on_cleanup(lambda: ses.delete_identity(Identity=upper))
    assert shouted == token, f"the upper-case domain got token {shouted!r}, not {token!r}"
    listed = _listed_domains(ses, domain)
    assert listed == [domain], f"ListIdentities holds {listed!r} for the domain, expected [{domain!r}]"

    attrs = ses.get_identity_verification_attributes(Identities=[domain])["VerificationAttributes"]
    assert attrs[domain]["VerificationToken"] == token, (
        f"GetIdentityVerificationAttributes reports token {attrs[domain]['VerificationToken']!r}"
    )
    assert attrs[domain]["VerificationStatus"] == "Pending", (
        f"the unpublished domain reports {attrs[domain]['VerificationStatus']!r}, expected 'Pending'"
    )

    ses.delete_identity(Identity=domain)
    assert _attributes_once_gone(ses, domain) == {}, "attributes remain for the deleted domain"

    reborn = ses.verify_domain_identity(Domain=domain)["VerificationToken"]
    assert reborn == token, (
        f"verifying the domain after DeleteIdentity minted {reborn!r}, not the earlier {token!r}"
    )
    assert _listed_domains(ses, domain) == [domain], "the re-verified domain is not listed once"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
