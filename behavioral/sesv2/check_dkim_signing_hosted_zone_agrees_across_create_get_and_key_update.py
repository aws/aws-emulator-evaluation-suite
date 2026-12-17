"""dkim-signing-hosted-zone-agrees-across-create-get-and-key-update."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dkim-signing-hosted-zone-agrees-across-create-get-and-key-update"
GROUP = "identity"
SERVICES = ["sesv2"]

# One DNS label: letters, digits and inner hyphens, at most 63 characters.
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call returns; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _forget_identity(sesv2, identity: str):
    def undo() -> None:
        try:
            sesv2.delete_email_identity(EmailIdentity=identity)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A domain identity's SigningHostedZone, the zone its DKIM CNAMEs point into, is one DNS name
    that CreateEmailIdentity, GetEmailIdentity and a key-length update all report alike.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/creating-identities.html
    """
    sesv2 = ctx.client("sesv2")
    domain = f"{ctx.unique_name('sim2real-hz-').lower()}.example"

    created = sesv2.create_email_identity(
        EmailIdentity=domain, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_forget_identity(sesv2, domain))
    assert created["IdentityType"] == "DOMAIN", (
        f"{domain!r} was created as {created['IdentityType']!r}, expected DOMAIN"
    )
    made = created["DkimAttributes"]
    zone = made["SigningHostedZone"]
    assert isinstance(zone, str) and re.fullmatch(rf"{_LABEL}(?:\.{_LABEL})+", zone), (
        f"CreateEmailIdentity's SigningHostedZone is not a multi-label DNS name: {zone!r}"
    )
    tokens = made["Tokens"]
    assert len(tokens) == 3 and len(set(tokens)) == 3, (
        f"a new Easy DKIM domain carries three distinct selectors, got {tokens!r}"
    )
    for token in tokens:
        assert re.fullmatch(_LABEL, token), (
            f"selector {token!r} cannot stand as the first label of a CNAME name or target"
        )

    read = sesv2.get_email_identity(EmailIdentity=domain)["DkimAttributes"]
    assert read["SigningHostedZone"] == zone, (
        f"GetEmailIdentity reports SigningHostedZone {read['SigningHostedZone']!r}, "
        f"while CreateEmailIdentity reported {zone!r}"
    )
    assert sorted(read["Tokens"]) == sorted(tokens), (
        f"GetEmailIdentity lists selectors {read['Tokens']!r}, CreateEmailIdentity {tokens!r}"
    )

    updated = sesv2.put_email_identity_dkim_signing_attributes(
        EmailIdentity=domain,
        SigningAttributesOrigin="AWS_SES",
        SigningAttributes={"NextSigningKeyLength": "RSA_1024_BIT"},
    )
    assert updated["SigningHostedZone"] == zone, (
        f"PutEmailIdentityDkimSigningAttributes reports SigningHostedZone "
        f"{updated['SigningHostedZone']!r}, the identity's zone is {zone!r}"
    )
    reread = sesv2.get_email_identity(EmailIdentity=domain)["DkimAttributes"]
    assert reread["SigningHostedZone"] == zone, (
        f"after the key-length update GetEmailIdentity reports {reread['SigningHostedZone']!r}, "
        f"expected the unchanged {zone!r}"
    )
    assert reread["NextSigningKeyLength"] == "RSA_1024_BIT", (
        f"the requested next key length did not persist: {reread['NextSigningKeyLength']!r}"
    )

    sesv2.delete_email_identity(EmailIdentity=domain)
    gone = _refusal(lambda: sesv2.get_email_identity(EmailIdentity=domain))
    assert gone == ("NotFoundException", f"Email identity <{domain}> does not exist."), (
        f"reading the deleted identity answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
