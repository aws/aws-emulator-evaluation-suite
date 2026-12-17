"""list-release-labels-next-token-with-changed-prefix-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-release-labels-next-token-with-changed-prefix-rejected"
GROUP = "pagination"
SERVICES = ["emr"]

_MAX_PAGES = 10


def _major_prefixes(emr) -> list[str]:
    """Each major-version prefix (``emr-<n>.``) of the release catalog, the one holding the most
    labels first, read from the target's own unfiltered listing so no catalog value is assumed."""
    counts: dict[str, int] = {}
    kwargs: dict = {"MaxResults": 100}
    for _ in range(_MAX_PAGES):
        page = emr.list_release_labels(**kwargs)
        for label in page["ReleaseLabels"]:
            if "." in label:
                prefix = label.split(".", 1)[0] + "."
                counts[prefix] = counts.get(prefix, 0) + 1
        if not page.get("NextToken"):
            break
        kwargs["NextToken"] = page["NextToken"]
    else:
        raise AssertionError(f"the unfiltered release catalog still paged after {_MAX_PAGES} pages")
    ranked = sorted(counts, key=lambda p: (-counts[p], p))
    assert len(ranked) >= 2 and counts[ranked[0]] >= 2, (
        f"the release catalog holds no two major versions, one with two labels: {counts!r}"
    )
    return ranked


def _refused(fn) -> tuple[str, int, str]:
    """Code, HTTP status and message of the refusal ``fn`` draws; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


@tags("axis:rejection", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ListReleaseLabels NextToken pages only the filter it was issued for: sent with another
    Prefix it is refused, while the same token with its own Prefix returns the next label.

    Reference: https://docs.aws.amazon.com/emr/latest/APIReference/API_ListReleaseLabels.html
    """
    emr = ctx.client("emr")
    prefixes = _major_prefixes(emr)
    issued_for, changed_to = prefixes[0], prefixes[1]
    own = {"Prefix": issued_for}

    head = emr.list_release_labels(Filters=own, MaxResults=1)
    first = head["ReleaseLabels"]
    assert len(first) == 1 and first[0].startswith(issued_for), (
        f"Prefix {issued_for!r} with MaxResults=1 returned {first!r}"
    )
    token = head.get("NextToken")
    assert isinstance(token, str) and len(token) >= 16, (
        f"a one-label page of the {issued_for!r} releases carried NextToken {token!r}"
    )

    other = emr.list_release_labels(Filters={"Prefix": changed_to}, MaxResults=1)
    assert len(other["ReleaseLabels"]) == 1 and other["ReleaseLabels"][0].startswith(changed_to), (
        f"Prefix {changed_to!r} without a token returned {other['ReleaseLabels']!r}"
    )

    got = _refused(
        lambda: emr.list_release_labels(
            Filters={"Prefix": changed_to}, MaxResults=1, NextToken=token
        )
    )
    assert got == (
        "ValidationException",
        400,
        "Pagination token exception in operation 'ListReleaseLabels': "
        "filter parameters changed in the request",
    ), (
        f"a token issued for Prefix {issued_for!r} sent with Prefix {changed_to!r} drew {got!r}"
    )

    follow = emr.list_release_labels(Filters=own, MaxResults=1, NextToken=token)
    nxt = follow["ReleaseLabels"]
    assert len(nxt) == 1 and nxt[0].startswith(issued_for) and nxt[0] != first[0], (
        f"the token with its own Prefix returned {nxt!r} after first page {first!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
