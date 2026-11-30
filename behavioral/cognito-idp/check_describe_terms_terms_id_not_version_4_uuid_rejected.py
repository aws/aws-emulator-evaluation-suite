"""describe-terms-terms-id-not-version-4-uuid-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-terms-terms-id-not-version-4-uuid-rejected"
GROUP = "validation"
SERVICES = ["cognito-idp"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *gone):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeTerms refuses a TermsId whose version nibble is not 4, before any lookup happens.

    The pool's real id reads back, and an absent but well-formed version-4 id is not found instead.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-termsid-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-termsid-app-")
    )["UserPoolClient"]["ClientId"]

    link = "https://legal.example.com/privacy"
    terms_id = idp.create_terms(
        UserPoolId=pool_id, ClientId=client_id, TermsName="privacy-policy",
        TermsSource="LINK", Enforcement="NONE", Links={"cognito:default": link},
    )["Terms"]["TermsId"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_terms(UserPoolId=pool_id, TermsId=terms_id),
                             "ResourceNotFoundException"))

    read = idp.describe_terms(UserPoolId=pool_id, TermsId=terms_id)["Terms"]
    seen = (read["TermsId"], read["ClientId"], read["Links"])
    assert seen == (terms_id, client_id, {"cognito:default": link}), (
        f"DescribeTerms of the created terms returned id/client/links {seen!r}"
    )

    # The same digits with the version nibble set to 1 (a time-based UUID).
    version_1 = terms_id[:14] + "1" + terms_id[15:]
    got = _refusal(lambda: idp.describe_terms(UserPoolId=pool_id, TermsId=version_1))
    want = (
        "InvalidParameterException",
        f"1 validation error detected: Value '{version_1}' at 'termsId' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: ^[0-9a-fA-F]{8}-"
        "[0-9a-fA-F]{4}-[4][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$",
    )
    assert got == want, f"a version-1 TermsId gave {got!r}, expected {want!r}"

    absent = str(uuid.uuid4())
    got = _refusal(lambda: idp.describe_terms(UserPoolId=pool_id, TermsId=absent))
    want = ("ResourceNotFoundException", "Terms does not exist.")
    assert got == want, f"an absent version-4 TermsId gave {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
