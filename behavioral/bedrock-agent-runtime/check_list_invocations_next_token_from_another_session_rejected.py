"""list-invocations-next-token-from-another-session-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-invocations-next-token-from-another-session-rejected"
GROUP = "pagination"
SERVICES = ["bedrock-agent-runtime"]

_PER_SESSION = 3


def _close_session(client, session_id: str) -> None:
    """End the session, then delete it; a session already gone is fine."""
    for call in (client.end_session, client.delete_session):
        try:
            call(sessionIdentifier=session_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise


def _refusal(fn):
    """Return the (code, message) fn() is refused with; raise if it succeeds."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"call was accepted, returning {result!r}")


def _session_with_invocations(ctx, client) -> tuple:
    sid = client.create_session(tags={"sim2real": CHECK})["sessionId"]
    ctx.on_cleanup(lambda s=sid: _close_session(client, s))
    ids = {client.create_invocation(sessionIdentifier=sid)["invocationId"] for _ in range(_PER_SESSION)}
    return sid, ids


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A ListInvocations nextToken is bound to the session that issued it: another session refuses
    it with ValidationException, while the issuing session resumes on it.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_agent-runtime_ListInvocations.html
    """
    client = ctx.client("bedrock-agent-runtime")
    first_sid, first_ids = _session_with_invocations(ctx, client)
    other_sid, other_ids = _session_with_invocations(ctx, client)

    page = client.list_invocations(sessionIdentifier=first_sid, maxResults=1)
    token = page.get("nextToken")
    assert token, f"maxResults=1 over {_PER_SESSION} invocations carried no nextToken"

    got = _refusal(
        lambda: client.list_invocations(sessionIdentifier=other_sid, maxResults=1, nextToken=token)
    )
    assert got == ("ValidationException", "Next token for pagination is invalid"), (
        f"expected ('ValidationException', 'Next token for pagination is invalid'), got {got!r}"
    )

    # Positive control: the issuing session resumes on the same token to its remaining invocations.
    rest = client.list_invocations(sessionIdentifier=first_sid, maxResults=100, nextToken=token)
    resumed = {s["invocationId"] for s in page["invocationSummaries"] + rest["invocationSummaries"]}
    assert resumed == first_ids, (
        f"issuing session resumed to {len(resumed & first_ids)} of its {_PER_SESSION} invocations "
        f"and {len(resumed - first_ids)} others"
    )

    # The other session's own listing is untouched by the refused page.
    whole = client.list_invocations(sessionIdentifier=other_sid, maxResults=100)
    listed = {s["invocationId"] for s in whole["invocationSummaries"]}
    assert listed == other_ids, (
        f"other session lists {len(listed & other_ids)} of its {_PER_SESSION} invocations "
        f"and {len(listed - other_ids)} others"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
