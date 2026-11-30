"""list-recommendations-pages-own-recommendations-once."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-recommendations-pages-own-recommendations-once"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore"]

_HELPFULNESS = "arn:aws:bedrock-agentcore:::evaluator/Builtin.Helpfulness"
_SETTLED = ("COMPLETED", "FAILED")
_REC_ID = re.compile(r"^[0-9a-zA-Z_-]{1,48}-[0-9A-Z]{10}$")
_MODEL = "us.anthropic.claude-sonnet-4-20250514-v1:0"
_EXCHANGES = (
    ("When does the {o} office open?", "It opens at 9 am."),
    ("Is there parking at the {o} office?", "Yes, a lot behind the building."),
    ("Who runs the {o} office?", "The regional manager."),
)
_PAGE = 2


def _hold(read, ok, budget_s, pause_s, what):
    """Re-read every ``pause_s`` until ``ok``; raises naming the last value once ``budget_s`` passes."""
    limit = time.monotonic() + budget_s
    got = read()
    while not ok(got):
        if time.monotonic() > limit:
            raise AssertionError(f"{what} not seen in {budget_s}s; last {got!r}")
        time.sleep(pause_s)
        got = read()
    return got


def _office_traces(office, seed):
    """Three single-turn agent sessions about one office, as OTel spans with their log events."""
    base = int(time.time() * 1e9) - 60_000_000_000
    items = []
    for n, (ask, reply) in enumerate(_EXCHANGES):
        trace = f"{seed:08x}{n:024x}"
        agent_span, chat_span = f"a{seed:07x}{n:08x}", f"c{seed:07x}{n:08x}"
        session = f"{office}-visitor-{n}"
        resource = {"attributes": {"service.name": f"office-{office}", "session.id": session,
                                   "aws.service.type": "gen_ai_agent",
                                   "telemetry.sdk.name": "opentelemetry"}}
        scope = {"name": "strands.telemetry.tracer"}
        begin = base + n * 5_000_000_000
        common = {"gen_ai.system": "strands-agents", "session.id": session,
                  "gen_ai.request.model": _MODEL}
        items.append({
            "resource": resource, "scope": scope, "traceId": trace, "spanId": agent_span,
            "name": "invoke_agent Strands Agents", "kind": "INTERNAL",
            "startTimeUnixNano": begin, "endTimeUnixNano": begin + 2_000_000_000,
            "durationNano": 2_000_000_000, "status": {"code": "OK"},
            "attributes": {**common, "gen_ai.operation.name": "invoke_agent",
                           "gen_ai.agent.name": "Strands Agents"},
        })
        items.append({
            "resource": resource, "scope": scope, "traceId": trace, "spanId": chat_span,
            "parentSpanId": agent_span, "name": "chat", "kind": "CLIENT",
            "startTimeUnixNano": begin + 100_000_000, "endTimeUnixNano": begin + 1_900_000_000,
            "durationNano": 1_800_000_000, "status": {"code": "OK"},
            "attributes": {**common, "gen_ai.operation.name": "chat"},
        })
        for span in (agent_span, chat_span):
            items.append({
                "resource": resource, "scope": scope, "traceId": trace, "spanId": span,
                "timeUnixNano": begin + 2_000_000_000,
                "observedTimeUnixNano": begin + 2_000_000_000, "severityNumber": 9,
                "body": {
                    "input": {"messages": [{"role": "user", "content": {
                        "content": json.dumps([{"text": ask.format(o=office)}])}}]},
                    "output": {"messages": [{"role": "assistant", "content": {
                        "message": reply, "finish_reason": "end_turn"}}]},
                },
                "attributes": {"event.name": "strands.telemetry.tracer", "session.id": session},
            })
    return items


def _rec_status(client, rec_id):
    try:
        return client.get_recommendation(recommendationId=rec_id)["status"]
    except ClientError as err:
        if err.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _discard(client, rec_id):
    """Let the job finish, delete it, and wait until GetRecommendation answers not-found."""
    _hold(lambda: _rec_status(client, rec_id), lambda s: s is None or s in _SETTLED, 900, 10,
          "recommendation job finishing")
    try:
        client.delete_recommendation(recommendationId=rec_id)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _hold(lambda: _rec_status(client, rec_id), lambda s: s is None, 300, 5,
          "recommendation deletion")


def _walk_to_end(ctx, client):
    """Follow nextToken from the first page to the page that has none; returns per-page ids.
    A token handed out twice is a loop and raises, as does running out of the check's time."""
    pages, tokens, token = [], set(), None
    while True:
        left = ctx.time_left()
        if left is not None and left < 120:
            raise AssertionError(f"listing still had a nextToken after {len(pages)} pages")
        params = {"maxResults": _PAGE}
        if token:
            params["nextToken"] = token
        reply = client.list_recommendations(**params)
        pages.append([r["recommendationId"] for r in reply["recommendationSummaries"]])
        token = reply.get("nextToken")
        if not token:
            return pages
        assert token not in tokens, f"page {len(pages)} repeated an earlier nextToken"
        tokens.add(token)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListRecommendations at maxResults=2 pages by nextToken to a last page with none, listing
    every recommendation exactly once, each one this caller started among them.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/APIReference/API_ListRecommendations.html
    """
    client = ctx.client("bedrock-agentcore")

    mine = []
    for seed, office in enumerate(("north", "south", "west"), start=1):
        started = client.start_recommendation(
            name=f"sim2real{office}{uuid.uuid4().hex[:12]}",
            type="SYSTEM_PROMPT_RECOMMENDATION",
            recommendationConfig={"systemPromptRecommendationConfig": {
                "systemPrompt": {"text": f"You answer questions about the {office} office."},
                "agentTraces": {"sessionSpans": _office_traces(office, seed)},
                "evaluationConfig": {"evaluators": [{"evaluatorArn": _HELPFULNESS}]},
            }},
            tags={"sim2real": CHECK},
        )
        rec_id = started["recommendationId"]
        ctx.on_cleanup(lambda rid=rec_id: _discard(client, rid))
        assert _REC_ID.match(rec_id), f"recommendationId {rec_id!r} does not match the model pattern"
        mine.append(rec_id)

    own = set(mine)
    pages = _hold(lambda: _walk_to_end(ctx, client),
                  lambda pgs: own <= {rid for page in pgs for rid in page}, 60, 5,
                  "all three recommendations reached by paging")
    assert all(len(p) <= _PAGE for p in pages), (
        f"maxResults={_PAGE} returned pages of sizes {sorted({len(p) for p in pages})!r}"
    )
    assert len(pages) >= 2, f"three recommendations at maxResults={_PAGE} fit on {len(pages)} page"
    walked = [rid for page in pages for rid in page]
    assert len(walked) == len(set(walked)), (
        f"{len(walked) - len(set(walked))} id(s) repeated across {len(pages)} pages"
    )
    where = {rid: [n for n, p in enumerate(pages) if rid in p] for rid in mine}
    misplaced = [at for at in where.values() if len(at) != 1]
    assert not misplaced, (
        f"own recommendations not on exactly one page (page indexes): {misplaced!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
