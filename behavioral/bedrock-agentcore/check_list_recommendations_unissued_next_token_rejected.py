"""list-recommendations-unissued-next-token-rejected."""
from __future__ import annotations

import datetime as _dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-recommendations-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore"]

_UNISSUED = "eyJjdXJzb3IiOiAibmV2ZXItaXNzdWVkIn0="
_SETTLED = ("COMPLETED", "FAILED")
_RECOMMENDATION_ID = re.compile(r"^[0-9a-zA-Z_-]{1,48}-[0-9A-Z]{10}$")


def _rec_name(ctx, tag: str) -> str:
    raw = ctx.unique_name(f"sim2real_lrtok{tag}").replace("-", "_")
    return raw[:48]


def _drop_recommendation(agentcore, rec_id: str) -> None:
    """Delete once the job has settled, then wait until GetRecommendation no longer finds it."""
    deadline = time.monotonic() + 240.0
    deleted = False
    while True:
        try:
            status = agentcore.get_recommendation(recommendationId=rec_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not deleted and status in _SETTLED:
            agentcore.delete_recommendation(recommendationId=rec_id)
            deleted = True
        if time.monotonic() > deadline:
            raise AssertionError(f"recommendation {rec_id!r} still present ({status!r}) after 240 s")
        time.sleep(2.0)


def _drop_log_group(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _start(agentcore, name: str, log_group_arn: str) -> str:
    end = _dt.datetime.now(_dt.timezone.utc)
    out = agentcore.start_recommendation(
        name=name,
        type="SYSTEM_PROMPT_RECOMMENDATION",
        recommendationConfig={
            "systemPromptRecommendationConfig": {
                "systemPrompt": {"text": "Answer billing questions in two sentences."},
                "agentTraces": {
                    "cloudwatchLogs": {
                        "logGroupArns": [log_group_arn],
                        "serviceNames": ["paging-probe"],
                        "startTime": end - _dt.timedelta(days=1),
                        "endTime": end,
                    }
                },
                "evaluationConfig": {
                    "evaluators": [
                        {"evaluatorArn": "arn:aws:bedrock-agentcore:::evaluator/Builtin.Correctness"}
                    ]
                },
            }
        },
        tags={"sim2real": CHECK},
    )
    rec_id = out["recommendationId"]
    assert _RECOMMENDATION_ID.match(rec_id), (
        f"StartRecommendation returned an id of length {len(rec_id)} outside the RecommendationId pattern"
    )
    return rec_id


def _full_listing_size(agentcore) -> int:
    """How many summaries the whole listing holds, read at the largest page size."""
    count = 0
    token = None
    for _ in range(50):
        kwargs = {"maxResults": 100}
        if token:
            kwargs["nextToken"] = token
        page = agentcore.list_recommendations(**kwargs)
        count += len(page["recommendationSummaries"])
        token = page.get("nextToken")
        if not token:
            return count
    raise AssertionError("ListRecommendations kept issuing tokens after 50 pages of 100")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListRecommendations refuses a nextToken it never issued, while the tokens it issues walk
    the whole listing one per page, each summary once, ending with a page that carries no token.
    """
    agentcore = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")

    group = ctx.unique_name("/sim2real/agentcore-lrtok")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _drop_log_group(logs, g))
    arn = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"][0]["arn"]
    log_group_arn = arn[:-2] if arn.endswith(":*") else arn

    own: set[str] = set()
    for tag in ("a", "b"):
        rec_id = _start(agentcore, _rec_name(ctx, tag), log_group_arn)
        ctx.on_cleanup(lambda rid=rec_id: _drop_recommendation(agentcore, rid))
        own.add(rec_id)

    # The chain may run a few pages past the listing's size (an empty last page, a job started
    # meanwhile); a chain longer than that never ends.
    bound = _full_listing_size(agentcore) + 5
    seen: list[str] = []
    sizes: list[int] = []
    token = None
    for _ in range(bound):
        kwargs = {"maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = agentcore.list_recommendations(**kwargs)
        sizes.append(len(page["recommendationSummaries"]))
        seen.extend(s["recommendationId"] for s in page["recommendationSummaries"])
        token = page.get("nextToken")
        if not token:
            break
    else:
        raise AssertionError(f"one-per-page tokens ran past {bound} pages without ending")
    assert max(sizes) <= 1, f"maxResults=1 pages held {sizes!r} summaries"
    assert own <= set(seen), (
        f"paging one per page reached {len(own & set(seen))} of the 2 recommendations started"
    )
    assert len(seen) == len(set(seen)), f"a summary repeated across {len(seen)} paged entries"

    code, message = _refusal(
        lambda: agentcore.list_recommendations(maxResults=1, nextToken=_UNISSUED)
    )
    assert (code, message) == ("ValidationException", "Invalid nextToken"), (
        f"an unissued nextToken gave {code!r}: {message!r}"
    )

    for rec_id in sorted(own):
        got = agentcore.get_recommendation(recommendationId=rec_id)
        assert got["recommendationId"] == rec_id, f"GetRecommendation returned {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
