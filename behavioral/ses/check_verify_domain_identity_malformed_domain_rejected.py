"""verify-domain-identity-malformed-domain-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-domain-identity-malformed-domain-rejected"
GROUP = "identity"
SERVICES = ["ses"]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an acceptance fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the domain was expected to be refused but was accepted: {result!r}")


def _all_identities(ses):
    names = set()
    for page in ses.get_paginator("list_identities").paginate():
        names.update(page["Identities"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """VerifyDomainIdentity refuses a name with an illegal character, a leading hyphen, an empty
    label or an @ with InvalidParameterValue and creates no identity, while the well-formed
    domain built from the same label is accepted as Pending.
    """
    ses = ctx.client("ses")
    stem = ctx.unique_name("sim2real-baddom-")
    good = f"{stem}.example.com"
    bad = [
        f"{stem}_x!.example.com",
        f"-{stem}.example.com",
        f"{stem}..example.com",
        f"{stem}@example.com",
    ]

    accepted = ses.verify_domain_identity(Domain=good)["VerificationToken"]
    ctx.on_cleanup(lambda: ses.delete_identity(Identity=good))
    assert isinstance(accepted, str) and accepted.strip(), f"the legal domain got token {accepted!r}"

    for name in bad:
        got = _refusal(lambda n=name: ses.verify_domain_identity(Domain=n))
        assert got == ("InvalidParameterValue", f"Invalid domain name {name}."), (
            f"VerifyDomainIdentity({name!r}) answered {got!r}"
        )

    got = _refusal(lambda: ses.verify_domain_identity(Domain=""))
    assert got == ("InvalidParameterValue", "Domain name not specified."), (
        f"VerifyDomainIdentity with an empty domain answered {got!r}"
    )

    attrs = ses.get_identity_verification_attributes(Identities=[good])["VerificationAttributes"]
    status = attrs.get(good, {}).get("VerificationStatus")
    assert status == "Pending", f"the legal domain reads {status!r}, expected Pending"

    listed = _all_identities(ses)
    assert good in listed, "the legal domain is missing from ListIdentities"
    leaked = sorted(n for n in bad if n in listed)
    assert not leaked, f"refused names are listed as identities: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
