"""list-invocations-unissued-next-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-invocations-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["bedrock-agent-runtime"]

# Well-formed for the model (non-blank, under 2048 characters) but never minted by the service.
_FORGED_TOKEN = "eyJwYWdlIjogMn0" + "Q" * 24


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """ListInvocations refuses a nextToken it never issued with ValidationException, while the token
    it did issue for the same session still returns the remaining invocation exactly once.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_agent-runtime_ListInvocations.html
    """
    rt = ctx.client("bedrock-agent-runtime")

    session_id = rt.create_session(tags={"sim2real": CHECK})["sessionId"]
    ctx.on_cleanup(_session_teardown(rt, session_id))

    written = set()
    for label in ("first", "second"):
        made = rt.create_invocation(sessionIdentifier=session_id, description=f"{CHECK} {label}")
        written.add(made["invocationId"])

    # Positive control: a one-item page hands back a token, and that token yields the other item.
    first_page = _poll_first_page(rt, session_id, written)
    issued = first_page.get("nextToken")
    assert issued, f"a one-item page over two invocations carried no nextToken: {first_page!r}"
    head = [s["invocationId"] for s in first_page["invocationSummaries"]]

    got = _error(lambda: rt.list_invocations(sessionIdentifier=session_id, maxResults=1,
                                             nextToken=_FORGED_TOKEN))
    assert got == ("ValidationException", "Next token for pagination is invalid"), (
        f"a forged nextToken should be refused with ValidationException 'Next token for pagination "
        f"is invalid'; got {got!r}"
    )

    # The refusal leaves the issued token usable: it still resumes after the first page.
    rest = []
    token = issued
    for _ in range(5):
        page = rt.list_invocations(sessionIdentifier=session_id, maxResults=1, nextToken=token)
        rest.extend(s["invocationId"] for s in page["invocationSummaries"])
        token = page.get("nextToken")
        if not token:
            break
    else:
        raise AssertionError("ListInvocations kept issuing tokens past both invocations")
    assert sorted(head + rest) == sorted(written), (
        f"the issued token should complete the listing of exactly {sorted(written)!r}; first page "
        f"{head!r}, resumed pages {rest!r}"
    )


def _poll_first_page(rt, session_id, written, attempts: int = 10):
    """Read a one-item first page until the listing reflects both invocations."""
    page = None
    for i in range(attempts):
        page = rt.list_invocations(sessionIdentifier=session_id, maxResults=1)
        if page.get("nextToken") and page["invocationSummaries"]:
            if page["invocationSummaries"][0]["invocationId"] in written:
                return page
        time.sleep(min(2.0, 0.5 * (i + 1)))
    raise AssertionError(f"ListInvocations never showed a full first page over two invocations: {page!r}")


def _error(fn):
    """The (code, message) a call is refused with; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _session_teardown(rt, session_id):
    """End then delete the session; a session already gone is the only tolerated error."""

    def undo() -> None:
        try:
            rt.end_session(sessionIdentifier=session_id)
            rt.delete_session(sessionIdentifier=session_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
