"""terms-pair-per-client-describes-each-member-as-created."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'terms-pair-per-client-describes-each-member-as-created'
GROUP = 'terms'
SERVICES = ['cognito-idp']

_USE_LINKS = {
    "cognito:default": "https://example.com/legal/use",
    "cognito:french": "https://example.com/fr/legal/use",
    "cognito:japanese": "https://example.com/ja/legal/use",
}
_PRIVACY_LINKS = {"cognito:default": "https://example.org/privacy"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A client holds a terms-of-use and a privacy-policy document at once; DescribeTerms returns
    each one's name, source, enforcement, links, pool and client exactly as created, and deleting
    one leaves the other describable.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-terms-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-behav-terms-app-")
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))

    wanted = {
        "terms-of-use": _USE_LINKS,
        "privacy-policy": _PRIVACY_LINKS,
    }
    ids = {}
    for name, links in wanted.items():
        terms_id = idp.create_terms(
            UserPoolId=pool_id, ClientId=client_id, TermsName=name,
            TermsSource="LINK", Enforcement="NONE", Links=links,
        )["Terms"]["TermsId"]
        ctx.on_cleanup(_teardown(
            lambda tid=terms_id: idp.delete_terms(UserPoolId=pool_id, TermsId=tid),
            "ResourceNotFoundException"))
        ids[name] = terms_id
    assert ids["terms-of-use"] != ids["privacy-policy"], (
        "the two documents of one client were given the same TermsId"
    )

    for name, links in wanted.items():
        got = idp.describe_terms(UserPoolId=pool_id, TermsId=ids[name])["Terms"]
        seen = {k: got.get(k) for k in
                ("TermsId", "UserPoolId", "ClientId", "TermsName", "TermsSource", "Enforcement")}
        expected = {"TermsId": ids[name], "UserPoolId": pool_id, "ClientId": client_id,
                    "TermsName": name, "TermsSource": "LINK", "Enforcement": "NONE"}
        mismatched = sorted(k for k in expected if seen[k] != expected[k])
        assert not mismatched, (
            f"DescribeTerms for {name!r} differs from the create on {mismatched!r}: "
            f"TermsName={seen['TermsName']!r} TermsSource={seen['TermsSource']!r} "
            f"Enforcement={seen['Enforcement']!r}"
        )
        assert got.get("Links") == links, (
            f"DescribeTerms for {name!r} returned Links {got.get('Links')!r}, expected {links!r}"
        )

    idp.delete_terms(UserPoolId=pool_id, TermsId=ids["privacy-policy"])
    gone = _refusal(lambda: idp.describe_terms(UserPoolId=pool_id, TermsId=ids["privacy-policy"]))
    assert gone == ("ResourceNotFoundException", "Terms does not exist."), (
        f"DescribeTerms of the deleted privacy-policy gave {gone!r}"
    )
    kept = idp.describe_terms(UserPoolId=pool_id, TermsId=ids["terms-of-use"])["Terms"]
    assert (kept.get("TermsName"), kept.get("Links")) == ("terms-of-use", _USE_LINKS), (
        f"the surviving terms-of-use changed after its sibling was deleted: "
        f"{kept.get('TermsName')!r} {kept.get('Links')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
