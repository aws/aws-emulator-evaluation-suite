"""list-release-labels-tampered-next-token-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-release-labels-tampered-next-token-rejected"
GROUP = "pagination"
SERVICES = ["emr"]


def _refused(fn) -> tuple[str, int, str]:
    """Code, HTTP status and message of the refusal ``fn`` draws; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _alter_middle(token: str) -> str:
    """The issued token with its middle character replaced, so it is no longer one AWS issued."""
    mid = len(token) // 2
    swap = "A" if token[mid] != "A" else "B"
    return token[:mid] + swap + token[mid + 1 :]


@tags("axis:rejection", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListReleaseLabels refuses an issued NextToken whose middle character was changed,
    while the unaltered token still pages to the next label.

    Reference: https://docs.aws.amazon.com/emr/latest/APIReference/API_ListReleaseLabels.html
    """
    emr = ctx.client("emr")

    head = emr.list_release_labels(MaxResults=1)
    first = head["ReleaseLabels"]
    assert len(first) == 1 and first[0].startswith("emr-"), (
        f"MaxResults=1 returned {first!r}, not one release label"
    )
    token = head.get("NextToken")
    assert isinstance(token, str) and len(token) >= 16, (
        f"a one-label page carried NextToken {token!r}"
    )

    altered = _alter_middle(token)
    got = _refused(lambda: emr.list_release_labels(MaxResults=1, NextToken=altered))
    assert altered != token, f"the altered token is the issued one: {altered!r}"
    assert got == (
        "ValidationException",
        400,
        "Pagination token exception in operation 'ListReleaseLabels': decryption error",
    ), (
        f"the issued NextToken with its middle character changed drew {got!r}"
    )

    follow = emr.list_release_labels(MaxResults=1, NextToken=token)
    nxt = follow["ReleaseLabels"]
    assert len(nxt) == 1 and nxt[0] != first[0], (
        f"the issued token returned {nxt!r} after first page {first!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
