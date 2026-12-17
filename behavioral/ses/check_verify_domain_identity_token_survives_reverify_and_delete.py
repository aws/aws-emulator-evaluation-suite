"""verify-domain-identity-token-survives-reverify-and-delete."""
from __future__ import annotations

import base64
import time

from behavioral_harness import tags

CHECK = "verify-domain-identity-token-survives-reverify-and-delete"
GROUP = "identity"
SERVICES = ["ses"]


def _listed_domains(ses):
    """Every Domain identity in the Region, across all pages."""
    names = set()
    for page in ses.get_paginator("list_identities").paginate(IdentityType="Domain"):
        names.update(page["Identities"])
    return names


def _await(read, want, what):
    """Poll ``read()`` until it equals ``want``; raise with the last value after 60 s."""
    deadline = time.monotonic() + 60
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: expected {want!r}, last read {got!r}")
        time.sleep(2)


def _token_shape(token):
    """A VerificationToken is base64 of 32 bytes, the value published as the TXT record."""
    assert isinstance(token, str), f"VerificationToken is {type(token).__name__}, not a string"
    raw = base64.b64decode(token, validate=True)
    assert len(raw) == 32, f"VerificationToken {token!r} decodes to {len(raw)} bytes, not 32"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The TXT token VerifyDomainIdentity returns is fixed for the domain: a repeat call and a
    call after DeleteIdentity return the same token, so a published record keeps verifying it,
    while a second domain gets a different one.
    """
    ses = ctx.client("ses")
    domain = ctx.unique_name("sim2real-txttok-") + ".example.com"
    other = ctx.unique_name("sim2real-txttok-") + ".example.com"

    token = ses.verify_domain_identity(Domain=domain)["VerificationToken"]
    ctx.on_cleanup(lambda: ses.delete_identity(Identity=domain))
    _token_shape(token)

    def attrs():
        entry = ses.get_identity_verification_attributes(Identities=[domain])["VerificationAttributes"]
        got = entry.get(domain)
        return None if got is None else (got.get("VerificationStatus"), got.get("VerificationToken"))

    _await(attrs, ("Pending", token), "the new domain's verification attributes")

    repeat = ses.verify_domain_identity(Domain=domain)["VerificationToken"]
    assert repeat == token, f"a repeat VerifyDomainIdentity minted {repeat!r}, the first gave {token!r}"
    _await(attrs, ("Pending", token), "attributes after the repeat call")

    other_token = ses.verify_domain_identity(Domain=other)["VerificationToken"]
    ctx.on_cleanup(lambda: ses.delete_identity(Identity=other))
    _token_shape(other_token)
    assert other_token != token, f"two different domains were given the same token {token!r}"

    ses.delete_identity(Identity=domain)
    _await(attrs, None, "the deleted domain's verification attributes")
    _await(lambda: domain in _listed_domains(ses), False, "the deleted domain in ListIdentities")

    reborn = ses.verify_domain_identity(Domain=domain)["VerificationToken"]
    assert reborn == token, (
        f"re-verifying the deleted domain minted {reborn!r}; the original token was {token!r}"
    )
    _await(attrs, ("Pending", token), "attributes after re-verifying the deleted domain")
    _await(lambda: domain in _listed_domains(ses), True, "the re-verified domain in ListIdentities")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
