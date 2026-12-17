"""list-channels-next-token-length-bounds-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channels-next-token-length-bounds-rejected"
GROUP = "list-channels"
SERVICES = ["kinesis"]

_TOKEN_MAX = 1048576


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected ListChannels to be refused, but it answered {result!r}")


def _brief(text: str) -> str:
    """A long message shown by its length and ends, so a failure stays readable."""
    if len(text) <= 300:
        return repr(text)
    return f"<{len(text)} chars: {text[:120]!r} ... {text[-120:]!r}>"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListChannels refuses a NextToken of 1048577 characters or none at the length check,
    while one of exactly 1048576 characters passes it and is refused only as an unissued token.

    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_ListChannels.html
    """
    # The SDK checks only a string's minimum length; an empty token must reach the service.
    kinesis = ctx.client("kinesis", config=Config(parameter_validation=False))

    first = kinesis.list_channels(MaxResults=1)
    assert isinstance(first.get("ChannelSummaries"), list), (
        f"ListChannels with no token returned no ChannelSummaries list: {first!r}"
    )

    over = "A" * (_TOKEN_MAX + 1)
    code, message = _refusal(lambda: kinesis.list_channels(NextToken=over))
    assert code == "ValidationException", (
        f"a {_TOKEN_MAX + 1}-character NextToken was refused with {code!r}, "
        f"not ValidationException: {_brief(message)}"
    )
    # A NextToken refusal never echoes the token's value.
    expected_over = (
        "1 validation error detected: Value at 'nextToken' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_TOKEN_MAX}"
    )
    assert message == expected_over, (
        f"the over-length NextToken message was {_brief(message)}, "
        f"expected {_brief(expected_over)}"
    )

    code, message = _refusal(lambda: kinesis.list_channels(NextToken=""))
    expected_empty = (
        "1 validation error detected: Value at 'nextToken' failed to satisfy "
        "constraint: Member must have length greater than or equal to 1"
    )
    assert (code, message) == ("ValidationException", expected_empty), (
        f"an empty NextToken was refused with {code!r} {_brief(message)}, "
        f"expected ValidationException {expected_empty!r}"
    )

    at_limit = "A" * _TOKEN_MAX
    code, message = _refusal(lambda: kinesis.list_channels(NextToken=at_limit))
    assert (code, message) == ("ValidationException", "Invalid NextToken."), (
        f"a {_TOKEN_MAX}-character NextToken was refused with {code!r} {_brief(message)}, "
        "expected the unissued-token refusal ValidationException 'Invalid NextToken.'"
    )

    again = kinesis.list_channels(MaxResults=1)
    assert isinstance(again.get("ChannelSummaries"), list), (
        f"ListChannels with no token stopped answering after the refusals: {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
