"""list-candidates-next-token-walks-each-candidate-once."""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-candidates-next-token-walks-each-candidate-once"
GROUP = "leaderboard-paging"
SERVICES = ["sagemaker"]

_TAGGED = [{"Key": "sim2real", "Value": CHECK}]
_ENTRANTS = ("walker-a", "walker-b", "walker-c", "walker-d")
_JUDGE = json.dumps({
    "DisplayName": "Helpfulness",
    "CustomBenchmark": {"Scorers": [{"BuiltInEvaluator": "Builtin.Correctness"}]},
    "MetricAggregations": [{"MetricName": "correctness", "Name": "helpful_mean",
                            "AggregationType": "mean", "Direction": "higher_is_better"}],
})


def _undo_unless_absent(undo, *absent: str):
    """Cleanup calling ``undo``; it returns quietly only on the resource's not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _limit(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 60.0))


def _poll(ctx, read, good, label: str, want: float = 240.0):
    """Re-read until ``good(answer)``; on timeout raise with the last answer."""
    end = time.monotonic() + _limit(ctx, want)
    while True:
        answer = read()
        if good(answer):
            return answer
        if time.monotonic() > end:
            raise AssertionError(f"{label} never held; last answer {answer!r}")
        time.sleep(2)


def _judge_doc(ctx, sm) -> str:
    """This run's hub and the evaluation-criteria document the candidates are scored against."""
    hub = ctx.unique_name("sim2real-lbwalk-hub-")
    sm.create_hub(HubName=hub, HubDescription="criteria for a walked leaderboard", Tags=_TAGGED)
    ctx.on_cleanup(_undo_unless_absent(lambda: sm.delete_hub(HubName=hub), "ResourceNotFound"))
    state = _poll(ctx, lambda: sm.describe_hub(HubName=hub)["HubStatus"],
                  lambda s: s in ("InService", "CreateFailed"), f"hub {hub} leaving creation")
    assert state == "InService", f"hub {hub} ended {state!r}, expected 'InService'"
    doc = ctx.unique_name("sim2real-lbwalk-judge-")
    arn = sm.import_hub_content(
        HubName=hub, HubContentName=doc, HubContentType="JsonDoc", HubContentVersion="1.0.0",
        DocumentSchemaVersion="2.0.0",
        HubContentDocument=json.dumps({"SubType": "AWS/EvaluationCriteria", "JsonContent": _JUDGE}),
        Tags=_TAGGED,
    )["HubContentArn"]
    ctx.on_cleanup(_undo_unless_absent(
        lambda: sm.delete_hub_content(HubName=hub, HubContentType="JsonDoc", HubContentName=doc,
                                      HubContentVersion="1.0.0"),
        "ResourceNotFound"))
    return arn


def _remove_board(sm, arn: str) -> None:
    """Delete the leaderboard once its removed candidates no longer block it."""
    for attempt in range(8):
        try:
            sm.delete_leaderboard(Arn=arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 16))


def _ids_at_once(sm, board: str) -> set[str]:
    page = sm.list_candidates(LeaderboardArn=board, MaxResults=100)
    return {item["CandidateId"] for item in page["Items"]}


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListCandidates at MaxResults=1 issues a NextToken on every page but the last, and the pages
    together hold each candidate exactly once, ordered by CandidateId when no SortBy is given.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_ListCandidates.html
    """
    sm = ctx.client("sagemaker")
    judge = _judge_doc(ctx, sm)
    board = sm.create_leaderboard(
        Name=ctx.unique_name("sim2real-lbwalk-"), Type="CUSTOMER_MODEL", Tags=_TAGGED
    )["Arn"]
    ctx.on_cleanup(_undo_unless_absent(lambda: _remove_board(sm, board), "ResourceNotFound"))

    ids: list[str] = []
    for n, entrant in enumerate(_ENTRANTS):
        cid = sm.add_candidate(
            LeaderboardArn=board, DisplayName=entrant,
            CandidateConfig={"CustomerModelConfig": {"ModelRef": entrant, "EvalCriteriaArn": judge}},
            EvaluationResults=[{
                "CriterionName": "helpfulness", "Metrics": {"helpful_mean": 0.2 * (n + 1)},
                "Producer": "EXTERNAL", "SourceId": f"{entrant}-pass",
                "RecordedAt": datetime(2026, 4, 2, 10, n, tzinfo=timezone.utc),
            }],
        )["CandidateId"]
        ctx.on_cleanup(_undo_unless_absent(
            lambda c=cid: sm.delete_candidate(LeaderboardArn=board, CandidateId=c),
            "ResourceNotFound"))
        ids.append(cid)
    assert len(set(ids)) == len(_ENTRANTS), f"four distinct models produced ids {ids!r}"

    # Added candidates reach ListCandidates after a short delay.
    _poll(ctx, lambda: _ids_at_once(sm, board), lambda got: got == set(ids),
          f"one ListCandidates page holding all of {sorted(ids)!r}")

    pages: list[list[str]] = []
    token = None
    while True:
        extra = {"NextToken": token} if token else {}
        page = sm.list_candidates(LeaderboardArn=board, MaxResults=1, **extra)
        pages.append([item["CandidateId"] for item in page["Items"]])
        token = page.get("NextToken")
        if not token:
            break
        assert len(pages) <= len(_ENTRANTS), (
            f"still handed a NextToken after {len(pages)} one-item pages for {len(_ENTRANTS)} "
            f"candidates: {pages!r}"
        )

    oversized = [p for p in pages if len(p) > 1]
    assert oversized == [], f"pages over MaxResults=1: {oversized!r}"
    walked = [cid for p in pages for cid in p]
    assert len(walked) == len(set(walked)), f"a candidate appeared on two pages: {walked!r}"
    assert sorted(walked) == sorted(ids), f"the walk held {sorted(walked)!r}, expected {sorted(ids)!r}"
    assert walked == sorted(ids, reverse=True), (
        f"the walk ran {walked!r}; with no SortBy it must follow CandidateId in the default "
        f"descending order {sorted(ids, reverse=True)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
