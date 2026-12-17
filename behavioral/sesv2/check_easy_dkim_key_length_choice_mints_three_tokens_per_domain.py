"""easy-dkim-key-length-choice-mints-three-tokens-per-domain."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "easy-dkim-key-length-choice-mints-three-tokens-per-domain"
GROUP = "identity"
SERVICES = ["sesv2"]

_TOKEN = re.compile(r"[a-z0-9]{32}")


def _gone_ok(sesv2, identity: str):
    def undo() -> None:
        try:
            sesv2.delete_email_identity(EmailIdentity=identity)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


def _domain(sesv2, ctx, length: str) -> tuple[str, dict, dict]:
    """Create a reserved-name domain identity with Easy DKIM at ``length``; (name, create, get)."""
    name = f"{ctx.unique_name('sim2real-dkim-').lower()}.example.com"
    made = sesv2.create_email_identity(
        EmailIdentity=name,
        DkimSigningAttributes={"NextSigningKeyLength": length},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone_ok(sesv2, name))
    return name, made, sesv2.get_email_identity(EmailIdentity=name)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A domain identity created with Easy DKIM NextSigningKeyLength RSA_2048_BIT lists three
    distinct DKIM tokens, which GetEmailIdentity repeats with that key length; an RSA_1024_BIT
    twin gets its own three tokens.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/getting-started-sending.html
    """
    sesv2 = ctx.client("sesv2")
    names, token_sets = [], []
    for length in ("RSA_2048_BIT", "RSA_1024_BIT"):
        name, made, read = _domain(sesv2, ctx, length)
        names.append(name)
        assert made["IdentityType"] == "DOMAIN", (
            f"{length}: create reported IdentityType {made['IdentityType']!r}, expected 'DOMAIN'"
        )
        tokens = made["DkimAttributes"]["Tokens"]
        odd = [len(t) for t in tokens if not _TOKEN.fullmatch(t)]
        assert not odd, (
            f"{length}: {len(odd)} token(s) are not 32 lowercase alphanumerics (lengths {odd!r})"
        )
        assert len(tokens) == 3 and len(set(tokens)) == 3, (
            f"{length}: create listed {len(tokens)} token(s), {len(set(tokens))} distinct; expected 3"
        )
        dkim = read["DkimAttributes"]
        assert sorted(dkim["Tokens"]) == sorted(tokens), (
            f"{length}: GetEmailIdentity tokens {dkim['Tokens']!r} differ from create's {tokens!r}"
        )
        assert dkim["NextSigningKeyLength"] == length, (
            f"{length}: GetEmailIdentity NextSigningKeyLength is {dkim['NextSigningKeyLength']!r}"
        )
        assert dkim["SigningAttributesOrigin"] == "AWS_SES", (
            f"{length}: SigningAttributesOrigin is {dkim['SigningAttributesOrigin']!r}, expected 'AWS_SES'"
        )
        token_sets.append(set(tokens))

    shared = token_sets[0] & token_sets[1]
    assert not shared, f"two separate domains share DKIM token(s): {len(shared)} in common"

    listed = _listed_types(sesv2, names)
    assert listed == {n: "DOMAIN" for n in names}, (
        f"ListEmailIdentities shows the created domains as {sorted(listed.values())!r}, "
        f"expected both as 'DOMAIN'"
    )


def _listed_types(sesv2, wanted: list[str], *, budget_s: float = 30.0) -> dict:
    """IdentityType per wanted name from ListEmailIdentities, polled until every name is listed."""
    deadline = time.monotonic() + budget_s
    while True:
        found, token = {}, None
        while True:
            page = sesv2.list_email_identities(**({"NextToken": token} if token else {}))
            for item in page["EmailIdentities"]:
                if item["IdentityName"] in wanted:
                    found[item["IdentityName"]] = item["IdentityType"]
            token = page.get("NextToken")
            if not token:
                break
        if len(found) == len(wanted) or time.monotonic() > deadline:
            return found
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
