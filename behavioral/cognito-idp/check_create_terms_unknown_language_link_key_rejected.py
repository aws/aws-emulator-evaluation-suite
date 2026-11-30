"""create-terms-unknown-language-link-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-terms-unknown-language-link-key-rejected"
GROUP = "terms-validation"
SERVICES = ["cognito-idp"]

DEFAULT_PAGE = "https://privacy.example.com/notice"
DUTCH_PAGE = "https://privacy.example.com/nl/notice"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises with what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, but should have been refused: {got!r}")


def _gone_ok(undo, code: str):
    """A cleanup running ``undo``; only ``code`` means the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return run_undo


def _terms_of(idp, pool_id: str) -> list[dict]:
    found, token = [], None
    while True:
        page = idp.list_terms(UserPoolId=pool_id, **({"NextToken": token} if token else {}))
        found.extend(page["Terms"])
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateTerms refuses a Links key naming a language outside the cognito:<language> set and
    stores nothing; a listed language key passes that grammar and, beside cognito:default, is
    created and read back."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-terms-lang-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                            "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="terms-holder"
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_gone_ok(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))

    def create(links: dict):
        return idp.create_terms(UserPoolId=pool_id, ClientId=client_id, TermsName="privacy-policy",
                                TermsSource="LINK", Enforcement="NONE", Links=links)

    got = _refusal(lambda: create({"cognito:flemish": DUTCH_PAGE}))
    want = (
        "InvalidParameterException",
        f"1 validation error detected: Value '{{cognito:flemish={DUTCH_PAGE}}}' at 'links' failed "
        "to satisfy constraint: Map keys must satisfy constraint: [Member must satisfy regular "
        "expression pattern: ^cognito:(default|english|french|spanish|german|bahasa-indonesia|"
        "italian|japanese|korean|portuguese-brazil|chinese-(simplified|traditional)|dutch)$]",
    )
    assert got == want, f"an unlisted language key was refused with {got!r}, expected {want!r}"
    stored = _terms_of(idp, pool_id)
    assert stored == [], f"ListTerms holds {stored!r} after the refused create, expected none"

    # A listed language passes the key grammar; a document also needs its cognito:default link.
    partial = _refusal(lambda: create({"cognito:dutch": DUTCH_PAGE}))
    assert partial == ("InvalidParameterException", "'cognito:default' entry is required"), (
        f"a listed language key without cognito:default was answered {partial!r}"
    )
    assert _terms_of(idp, pool_id) == [], "a refused CreateTerms left a terms document behind"

    links = {"cognito:default": DEFAULT_PAGE, "cognito:dutch": DUTCH_PAGE}
    terms = create(links)["Terms"]
    ctx.on_cleanup(_gone_ok(
        lambda: idp.delete_terms(UserPoolId=pool_id, TermsId=terms["TermsId"]),
        "ResourceNotFoundException"))

    read = idp.describe_terms(UserPoolId=pool_id, TermsId=terms["TermsId"])["Terms"]
    assert read["Links"] == links, f"DescribeTerms returned Links {read['Links']!r}, expected {links!r}"
    assert read["ClientId"] == client_id, "DescribeTerms names a client other than the one used"
    # ListTerms may trail the create; poll until the listing settles on a non-empty answer.
    listed: list = []
    for attempt in range(10):
        listed = [t["TermsId"] for t in _terms_of(idp, pool_id)]
        if listed:
            break
        time.sleep(min(2 ** attempt, 8))
    assert listed == [terms["TermsId"]], (
        f"ListTerms holds {len(listed)} terms document(s), expected only the accepted one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
