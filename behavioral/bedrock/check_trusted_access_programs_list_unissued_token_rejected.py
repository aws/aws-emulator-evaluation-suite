"""trusted-access-programs-list-unissued-token-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trusted-access-programs-list-unissued-token-rejected"
GROUP = "pagination"
SERVICES = ["bedrock"]

_UNISSUED = "dHJ1c3RlZC1wcm9ncmFtcy1wYWdlLTI"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    result.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTrustedAccessPrograms issues no nextToken and refuses one it never issued with
    ValidationException, while the same call without the token lists the programs.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_ListTrustedAccessPrograms.html
    """
    bedrock = ctx.client("bedrock")
    control = bedrock.list_trusted_access_programs(maxResults=1)
    assert "nextToken" not in control, "the listing issued a nextToken it documents it omits"
    listed = [p["programId"] for p in control["programSummaries"]]

    got = _refusal(lambda: bedrock.list_trusted_access_programs(maxResults=1, nextToken=_UNISSUED))
    assert got == ("ValidationException", "Invalid nextToken."), (
        f"a never-issued nextToken was answered with {got!r}"
    )

    again = [p["programId"] for p in bedrock.list_trusted_access_programs(maxResults=1)["programSummaries"]]
    assert again == listed and listed, (
        f"the tokenless listing changed around the refusal: before={listed!r} after={again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
