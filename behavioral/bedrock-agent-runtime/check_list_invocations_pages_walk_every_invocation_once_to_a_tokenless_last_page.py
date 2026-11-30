"""list-invocations-pages-walk-every-invocation-once-to-a-tokenless-last-page."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-invocations-pages-walk-every-invocation-once-to-a-tokenless-last-page"
GROUP = "pagination"
SERVICES = ["bedrock-agent-runtime"]

_INVOCATIONS = 5
_PAGE = 2
_MAX_PAGES = 10


def _close_session(client, session_id: str) -> None:
    """End the session, then delete it; a session already gone is fine."""
    for call in (client.end_session, client.delete_session):
        try:
            call(sessionIdentifier=session_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise


@tags("axis:happy-path", "cap:c2", "concern:representation", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListInvocations at maxResults=2 hands a nextToken on each page until the last page carries
    none, and the pages together hold each of the session's five invocations exactly once.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_agent-runtime_ListInvocations.html
    """
    client = ctx.client("bedrock-agent-runtime")
    session_id = client.create_session(tags={"sim2real": CHECK})["sessionId"]
    ctx.on_cleanup(lambda sid=session_id: _close_session(client, sid))

    created = []
    for n in range(_INVOCATIONS):
        resp = client.create_invocation(
            sessionIdentifier=session_id, description=f"paging leg {n}"
        )
        created.append(resp["invocationId"])
    assert len(set(created)) == _INVOCATIONS, (
        f"CreateInvocation returned {len(set(created))} distinct ids for {_INVOCATIONS} calls"
    )

    pages = []
    token = None
    while True:
        assert len(pages) < _MAX_PAGES, (
            f"still handed a nextToken after {_MAX_PAGES} pages of {_PAGE} for "
            f"{_INVOCATIONS} invocations; page sizes so far {[len(p) for p in pages]!r}"
        )
        kwargs = {"sessionIdentifier": session_id, "maxResults": _PAGE}
        if token is not None:
            kwargs["nextToken"] = token
        resp = client.list_invocations(**kwargs)
        summaries = resp["invocationSummaries"]
        assert len(summaries) <= _PAGE, (
            f"page {len(pages) + 1} held {len(summaries)} summaries at maxResults={_PAGE}"
        )
        for s in summaries:
            assert s["sessionId"] == session_id, (
                f"a summary on page {len(pages) + 1} names another session: {s['sessionId']!r}"
            )
        pages.append([s["invocationId"] for s in summaries])
        token = resp.get("nextToken")
        if token is None:
            break
        assert summaries, f"page {len(pages)} was empty yet carried a nextToken"

    walked = [i for page in pages for i in page]
    repeated = sorted({i for i in walked if walked.count(i) > 1})
    assert not repeated, f"{len(repeated)} invocation id(s) appeared on more than one page"
    assert set(walked) == set(created), (
        f"paged walk holds {len(set(walked) & set(created))} of the {_INVOCATIONS} created "
        f"invocations and {len(set(walked) - set(created))} others; page sizes "
        f"{[len(p) for p in pages]!r}"
    )
    assert len(pages) >= -(-_INVOCATIONS // _PAGE), (
        f"{_INVOCATIONS} invocations at {_PAGE} per page need at least "
        f"{-(-_INVOCATIONS // _PAGE)} pages, got {len(pages)}"
    )

    # An unpaged read of the same session returns the same set in one page with no token.
    whole = client.list_invocations(sessionIdentifier=session_id, maxResults=1000)
    assert "nextToken" not in whole, "a listing larger than the session still carried a nextToken"
    assert sorted(s["invocationId"] for s in whole["invocationSummaries"]) == sorted(walked), (
        f"one-page listing has {len(whole['invocationSummaries'])} summaries, paged walk "
        f"{len(walked)}; the two sets differ"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
