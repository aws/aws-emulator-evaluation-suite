"""create-terms-empty-links-map-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-terms-empty-links-map-rejected"
GROUP = "terms"
SERVICES = ["cognito-idp"]

# Every language key LinksType admits: thirteen, the map's maximum entry count.
_LANGUAGES = (
    "default", "dutch", "english", "french", "spanish", "german", "bahasa-indonesia",
    "italian", "japanese", "korean", "portuguese-brazil", "chinese-simplified",
    "chinese-traditional",
)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _guarded(undo, *gone: str):
    """Cleanup that treats only the named not-found codes as already deleted."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _terms_names(idp, pool_id: str) -> list[str]:
    names, token = [], None
    while True:
        kwargs = {"UserPoolId": pool_id}
        if token:
            kwargs["NextToken"] = token
        page = idp.list_terms(**kwargs)
        names += [t["TermsName"] for t in page["Terms"]]
        token = page.get("NextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTerms refuses an empty Links map and stores no terms document, while the same
    request carrying a link for each of the thirteen admitted languages is stored whole.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-termlinks-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _guarded(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-termlinks-app-")
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _guarded(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )

    def _create(links: dict):
        return idp.create_terms(
            UserPoolId=pool_id,
            ClientId=client_id,
            TermsName="privacy-policy",
            TermsSource="LINK",
            Enforcement="NONE",
            Links=links,
        )

    code, message = _refusal(lambda: _create({}))
    expected = (
        "1 validation error detected: Value '{}' at 'links' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1"
    )
    assert (code, message) == ("InvalidParameterException", expected), (
        f"an empty Links map gave {code!r}: {message!r}"
    )
    assert _terms_names(idp, pool_id) == [], "a terms document was listed after the refusal"

    links = {f"cognito:{lang}": f"https://www.example.com/privacy/{lang}" for lang in _LANGUAGES}
    terms = _create(links)["Terms"]
    terms_id = terms["TermsId"]
    ctx.on_cleanup(
        _guarded(
            lambda: idp.delete_terms(UserPoolId=pool_id, TermsId=terms_id),
            "ResourceNotFoundException",
        )
    )

    stored = idp.describe_terms(UserPoolId=pool_id, TermsId=terms_id)["Terms"]
    assert stored["Links"] == links, (
        f"stored {len(stored['Links'])} links with keys {sorted(stored['Links'])!r}, "
        f"expected all {len(links)}"
    )
    assert _terms_names(idp, pool_id) == ["privacy-policy"], (
        f"terms listed after the legal create were {_terms_names(idp, pool_id)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
