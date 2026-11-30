"""create-terms-unsupported-terms-source-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-terms-unsupported-terms-source-rejected"
GROUP = "terms-validation"
SERVICES = ["cognito-idp"]

_LINKS = {"cognito:default": "https://policies.example.com/privacy"}


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _terms_names(idp, pool_id: str) -> list[str]:
    names, token = [], None
    while True:
        page = idp.list_terms(UserPoolId=pool_id, **({"NextToken": token} if token else {}))
        names.extend(t["TermsName"] for t in page["Terms"])
        token = page.get("NextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateTerms accepts only the LINK terms source: any other value is refused and stores no
    document, while the identical request with LINK creates one that reads back.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-terms-src-"),
        UserPoolTier="ESSENTIALS",
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-terms-app-"), GenerateSecret=False
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))

    request = {
        "UserPoolId": pool_id,
        "ClientId": client_id,
        "TermsName": "privacy-policy",
        "Enforcement": "NONE",
        "Links": _LINKS,
    }
    code, message = _refusal(lambda: idp.create_terms(TermsSource="EMBEDDED", **request))
    assert (code, message) == (
        "InvalidParameterException",
        "1 validation error detected: Value 'EMBEDDED' at 'termsSource' failed to satisfy "
        "constraint: Member must satisfy enum value set: [LINK]",
    ), f"TermsSource EMBEDDED gave {code!r} / {message!r}"
    assert _terms_names(idp, pool_id) == [], "a terms document exists after the refused create"

    created = idp.create_terms(TermsSource="LINK", **request)["Terms"]
    terms_id = created["TermsId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_terms(UserPoolId=pool_id, TermsId=terms_id), "ResourceNotFoundException"
    ))

    stored = idp.describe_terms(UserPoolId=pool_id, TermsId=terms_id)["Terms"]
    assert (stored["TermsSource"], stored["Links"], stored["ClientId"]) == ("LINK", _LINKS, client_id), (
        f"the LINK document reads back as source {stored['TermsSource']!r}, links {stored['Links']!r}"
    )
    assert _terms_names(idp, pool_id) == ["privacy-policy"], (
        f"the pool lists terms {_terms_names(idp, pool_id)!r} after the LINK create"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
