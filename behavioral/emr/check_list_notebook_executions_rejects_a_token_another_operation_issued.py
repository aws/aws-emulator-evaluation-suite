"""list-notebook-executions-rejects-a-token-another-operation-issued."""
from __future__ import annotations

import base64
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-notebook-executions-rejects-a-token-another-operation-issued"
GROUP = "pagination"
SERVICES = ["emr"]

_URLSAFE_B64 = re.compile(r"[A-Za-z0-9_-]+={0,2}")


def _refusal(fn) -> tuple[str, int, str]:
    """(code, HTTP status, message) of what ``fn`` is refused with; a success raises."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Message", "")
    raise AssertionError(f"a page token minted by ListReleaseLabels was accepted: {got!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A page token is bound to the operation that issued it: the ListReleaseLabels NextToken
    still pages ListReleaseLabels, yet ListNotebookExecutions refuses it as its Marker.

    Reference: https://docs.aws.amazon.com/emr/latest/APIReference/API_ListNotebookExecutions.html
    Reference: https://docs.aws.amazon.com/emr/latest/APIReference/API_ListReleaseLabels.html
    """
    emr = ctx.client("emr")

    head = emr.list_release_labels(MaxResults=1)
    labels = head["ReleaseLabels"]
    token = head.get("NextToken")
    assert len(labels) == 1, f"MaxResults=1 returned {len(labels)} release labels: {labels!r}"
    assert isinstance(token, str), (
        f"a one-label page of every release label carried no string NextToken: {sorted(head)!r}"
    )
    assert _URLSAFE_B64.fullmatch(token) and len(token) % 4 == 0, (
        f"the NextToken is not padded URL-safe base64: {token!r}"
    )
    assert len(base64.urlsafe_b64decode(token)) >= 16 and token not in labels, (
        f"the NextToken is not an opaque blob of at least 16 bytes: {token!r}"
    )

    code, status, message = _refusal(
        lambda: emr.list_notebook_executions(Marker=token)
    )
    assert token in message, f"the refusal does not quote the Marker it refused: {message!r}"
    assert (code, status, message.replace(token, "<marker>")) == (
        "ValidationException", 400, "Marker '<marker>' is not valid."
    ), f"the ListReleaseLabels token as a Marker drew {(code, status, message)!r}"

    nxt = emr.list_release_labels(MaxResults=1, NextToken=token)
    following = nxt["ReleaseLabels"]
    assert len(following) == 1 and following[0] != labels[0], (
        f"after the refusal the issuing operation's token paged to {following!r}, "
        f"expected one label other than {labels[0]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
