"""list-invocation-steps-unissued-next-token-rejected."""
from __future__ import annotations

import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-invocation-steps-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["bedrock-agent-runtime"]

_STEPS = 3
_FORGED_TOKEN = "c2ltMnJlYWwtdW5pc3N1ZWQtY3Vyc29yLTAwMQ" + "Q" * 24
_EXPECTED_MESSAGE = "Next token for pagination is invalid"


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


def _step_ids(client, session_id: str, invocation_id: str) -> list:
    """Every step id of the invocation, following nextToken to the end."""
    ids, token = [], None
    for _ in range(20):
        kwargs = {"sessionIdentifier": session_id, "invocationIdentifier": invocation_id}
        if token:
            kwargs["nextToken"] = token
        resp = client.list_invocation_steps(**kwargs)
        ids.extend(s["invocationStepId"] for s in resp["invocationStepSummaries"])
        token = resp.get("nextToken")
        if not token:
            return ids
    raise AssertionError("ListInvocationSteps kept returning a nextToken after 20 pages")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListInvocationSteps refuses a well-formed nextToken it never issued with ValidationException,
    while the token it did issue for the same listing resumes it on the remaining steps.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_agent-runtime_ListInvocationSteps.html
    """
    client = ctx.client("bedrock-agent-runtime")
    session_id = client.create_session(tags={"sim2real": CHECK})["sessionId"]
    ctx.on_cleanup(lambda sid=session_id: _close_session(client, sid))
    invocation_id = client.create_invocation(sessionIdentifier=session_id)["invocationId"]

    base = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    written = []
    for n in range(_STEPS):
        resp = client.put_invocation_step(
            sessionIdentifier=session_id,
            invocationIdentifier=invocation_id,
            invocationStepTime=base + datetime.timedelta(seconds=n),
            payload={"contentBlocks": [{"text": f"checkpoint {n}"}]},
        )
        written.append(resp["invocationStepId"])

    # Positive control: the first page of one step hands back a token that resumes the listing.
    first = client.list_invocation_steps(
        sessionIdentifier=session_id, invocationIdentifier=invocation_id, maxResults=1
    )
    assert len(first["invocationStepSummaries"]) == 1, (
        f"maxResults=1 page held {len(first['invocationStepSummaries'])} summaries"
    )
    issued = first.get("nextToken")
    assert issued, f"first page of 1 over {_STEPS} steps carried no nextToken"
    assert issued != _FORGED_TOKEN, "the forged token collides with the one the service issued"
    rest = client.list_invocation_steps(
        sessionIdentifier=session_id,
        invocationIdentifier=invocation_id,
        maxResults=1000,
        nextToken=issued,
    )
    resumed = [s["invocationStepId"] for s in first["invocationStepSummaries"]] + [
        s["invocationStepId"] for s in rest["invocationStepSummaries"]
    ]
    assert sorted(resumed) == sorted(written), (
        f"issued token resumed to {len(resumed)} steps; expected the {_STEPS} written ones"
    )

    got = _refusal(
        lambda: client.list_invocation_steps(
            sessionIdentifier=session_id,
            invocationIdentifier=invocation_id,
            nextToken=_FORGED_TOKEN,
        )
    )
    assert got == ("ValidationException", _EXPECTED_MESSAGE), (
        f"expected ('ValidationException', {_EXPECTED_MESSAGE!r}), got {got!r}"
    )

    # The refusal left the listing intact: a fresh walk still returns every written step.
    after = _step_ids(client, session_id, invocation_id)
    assert sorted(after) == sorted(written), (
        f"after the refused page the walk returns {len(after)} steps, expected {_STEPS}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
