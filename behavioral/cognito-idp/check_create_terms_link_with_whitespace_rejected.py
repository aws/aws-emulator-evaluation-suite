"""create-terms-link-with-whitespace-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-terms-link-with-whitespace-rejected"
GROUP = "terms-validation"
SERVICES = ["cognito-idp"]

_SPACED = "https://legal.example.org/terms of use"
_JOINED = "https://legal.example.org/terms-of-use"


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


def _listed_terms(idp, pool_id: str) -> list[str]:
    names, token = [], None
    while True:
        page = idp.list_terms(UserPoolId=pool_id, **({"NextToken": token} if token else {}))
        names.extend(t["TermsName"] for t in page["Terms"])
        token = page.get("NextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A terms link holds only letters, marks, symbols, digits and punctuation: a URL with a
    space is refused and stores nothing, and the same URL with hyphens is stored as sent.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-terms-url-"),
        UserPoolTier="ESSENTIALS",
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-terms-web-"), GenerateSecret=False
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))

    def create(url: str):
        return idp.create_terms(
            UserPoolId=pool_id, ClientId=client_id, TermsName="terms-of-use", TermsSource="LINK",
            Enforcement="NONE", Links={"cognito:default": url},
        )

    code, message = _refusal(lambda: create(_SPACED))
    assert (code, message) == (
        "InvalidParameterException",
        f"1 validation error detected: Value '{{cognito:default={_SPACED}}}' at 'links' failed to "
        "satisfy constraint: Map value must satisfy constraint: [Member must have length less "
        "than or equal to 1024, Member must have length greater than or equal to 1, Member must "
        "satisfy regular expression pattern: ^[\\p{L}\\p{M}\\p{S}\\p{N}\\p{P}]+$]",
    ), f"a link containing a space gave {code!r} / {message!r}"
    assert _listed_terms(idp, pool_id) == [], "a terms document exists after the refused create"

    terms_id = create(_JOINED)["Terms"]["TermsId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_terms(UserPoolId=pool_id, TermsId=terms_id), "ResourceNotFoundException"
    ))
    stored = idp.describe_terms(UserPoolId=pool_id, TermsId=terms_id)["Terms"]
    assert stored["Links"] == {"cognito:default": _JOINED}, (
        f"the hyphenated link reads back as {stored['Links']!r}"
    )
    assert _listed_terms(idp, pool_id) == ["terms-of-use"], (
        f"the pool lists terms {_listed_terms(idp, pool_id)!r} after the accepted create"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
