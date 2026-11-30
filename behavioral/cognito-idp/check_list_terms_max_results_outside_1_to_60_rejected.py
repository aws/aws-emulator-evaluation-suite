"""list-terms-max-results-outside-1-to-60-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-terms-max-results-outside-1-to-60-rejected"
GROUP = "terms"
SERVICES = ["cognito-idp"]


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes mean the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the refused call; a call that succeeds fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {sorted(got)!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTerms returns the pool's terms at MaxResults 1 and 60 and refuses 0 and 61 as range
    violations, each naming the bound it broke.
    """
    idp = ctx.client("cognito-idp")
    # The SDK refuses MaxResults=0 locally; this client lets the service judge it.
    unchecked = ctx.client("cognito-idp", config=Config(parameter_validation=False))

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-termspage-"),
        UserPoolTier="ESSENTIALS",
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="terms-app",
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))

    terms_id = idp.create_terms(
        UserPoolId=pool_id,
        ClientId=client_id,
        TermsName="privacy-policy",
        TermsSource="LINK",
        Enforcement="NONE",
        Links={"cognito:default": "https://legal.example.org/privacy"},
    )["Terms"]["TermsId"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_terms(UserPoolId=pool_id, TermsId=terms_id),
                             "ResourceNotFoundException"))

    for size in (1, 60):
        listed = idp.list_terms(UserPoolId=pool_id, MaxResults=size)["Terms"]
        ids = [t["TermsId"] for t in listed]
        assert ids == [terms_id], (
            f"ListTerms with MaxResults={size} returned {len(ids)} terms, expected the pool's one")

    code, message = _refusal(lambda: idp.list_terms(UserPoolId=pool_id, MaxResults=61))
    assert (code, message) == (
        "InvalidParameterException",
        "1 validation error detected: Value '61' at 'maxResults' failed to satisfy constraint: "
        "Member must have value less than or equal to 60",
    ), f"MaxResults=61 gave {code!r}: {message!r}"

    code, message = _refusal(lambda: unchecked.list_terms(UserPoolId=pool_id, MaxResults=0))
    assert (code, message) == (
        "InvalidParameterException",
        "1 validation error detected: Value '0' at 'maxResults' failed to satisfy constraint: "
        "Member must have value greater than or equal to 1",
    ), f"MaxResults=0 gave {code!r}: {message!r}"

    described = idp.describe_terms(UserPoolId=pool_id, TermsId=terms_id)["Terms"]
    assert described["TermsName"] == "privacy-policy", (
        f"DescribeTerms after the refusals returned name {described['TermsName']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
