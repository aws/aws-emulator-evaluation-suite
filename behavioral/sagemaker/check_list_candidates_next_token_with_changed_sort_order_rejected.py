"""list-candidates-next-token-with-changed-sort-order-rejected."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-candidates-next-token-with-changed-sort-order-rejected"
GROUP = "leaderboard"
SERVICES = ["sagemaker"]

_OWNER_TAG = [{"Key": "sim2real", "Value": CHECK}]
_CRITERION = "grounding"
_METRIC = "groundedness_avg"
_SCORED_AT = datetime(2026, 3, 2, 14, 30, tzinfo=timezone.utc)
#: LeaderboardCandidateId as the service model constrains it.
_CANDIDATE_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9-]{0,63}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` meets; an accepted call raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _poll(ctx, read, ok, about: str):
    """Re-read until ``ok(value)``, within the check's remaining time; raise quoting the last value."""
    left = ctx.time_left()
    span = 150.0 if left is None else max(10.0, min(150.0, left - 60.0))
    stop = time.monotonic() + span
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{about} did not hold within {span:.0f}s; last read {value!r}")
        time.sleep(2)


def _criteria_doc(ctx, sm) -> str:
    """A hub of this run's and one evaluation-criteria document in it; returns the document's ARN."""
    hub = ctx.unique_name("sim2real-lbtok-hub-")
    sm.create_hub(HubName=hub, HubDescription="criteria for a sorted leaderboard", Tags=_OWNER_TAG)
    ctx.on_cleanup(_teardown(lambda: sm.delete_hub(HubName=hub), "ResourceNotFound"))
    state = _poll(ctx, lambda: sm.describe_hub(HubName=hub)["HubStatus"],
                  lambda s: s not in ("Creating", "Updating"), f"hub {hub} settling")
    assert state == "InService", f"the hub settled in {state!r}, expected 'InService'"
    doc_name = ctx.unique_name("sim2real-lbtok-doc-")
    content = {
        "DisplayName": "Grounded answers",
        "CustomBenchmark": {"Scorers": [{"BuiltInEvaluator": "Builtin.Correctness"}]},
        "MetricAggregations": [{"MetricName": "correctness", "Name": _METRIC,
                                "AggregationType": "mean", "Direction": "higher_is_better"}],
    }
    arn = sm.import_hub_content(
        HubName=hub, HubContentName=doc_name, HubContentType="JsonDoc",
        HubContentVersion="1.0.0", DocumentSchemaVersion="2.0.0",
        HubContentDocument=json.dumps(
            {"SubType": "AWS/EvaluationCriteria", "JsonContent": json.dumps(content)}),
        Tags=_OWNER_TAG,
    )["HubContentArn"]
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_hub_content(HubName=hub, HubContentType="JsonDoc",
                                      HubContentName=doc_name, HubContentVersion="1.0.0"),
        "ResourceNotFound"))
    doc_arn = (rf"arn:aws(-cn|-us-gov)?:sagemaker:{re.escape(ctx.region)}:{ctx.account}:"
               rf"hub-content/{re.escape(hub)}/JsonDoc/{re.escape(doc_name)}/1\.0\.0")
    assert isinstance(arn, str) and re.fullmatch(doc_arn, arn), (
        f"ImportHubContent answered a HubContentArn not of the form hub-content/<hub>/JsonDoc/"
        f"<name>/<version> in this Region and account: {arn!r}"
    )
    return arn


def _drop_board(sm, arn: str) -> None:
    """Delete the leaderboard once the candidates just removed from it stop blocking the delete."""
    for attempt in range(8):
        try:
            sm.delete_leaderboard(Arn=arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 20))


def _enter(ctx, sm, board: str, model: str, criteria: str, score: float) -> str:
    cid = sm.add_candidate(
        LeaderboardArn=board, DisplayName=model,
        CandidateConfig={"CustomerModelConfig": {"ModelRef": model, "EvalCriteriaArn": criteria}},
        EvaluationResults=[{"CriterionName": _CRITERION, "Metrics": {_METRIC: score},
                            "Producer": "EXTERNAL", "SourceId": f"{model}-eval",
                            "RecordedAt": _SCORED_AT}],
    )["CandidateId"]
    ctx.on_cleanup(_teardown(lambda c=cid: sm.delete_candidate(LeaderboardArn=board, CandidateId=c),
                             "ResourceNotFound"))
    assert isinstance(cid, str) and _CANDIDATE_ID.fullmatch(cid), (
        f"AddCandidate answered a CandidateId outside its model pattern: {cid!r}"
    )
    return cid


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ListCandidates NextToken sent with a SortOrder other than the one that issued it is refused
    with ValidationException; sent with the same sorting it continues the ranking with no repeat.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_ListCandidates.html
    """
    sm = ctx.client("sagemaker")
    criteria = _criteria_doc(ctx, sm)
    board_name = ctx.unique_name("sim2real-lbtok-")
    board = sm.create_leaderboard(Name=board_name, Type="CUSTOMER_MODEL", Tags=_OWNER_TAG)["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_board(sm, board), "ResourceNotFound"))
    board_form = (rf"arn:aws(-cn|-us-gov)?:sagemaker:{re.escape(ctx.region)}:{ctx.account}:"
                  rf"leaderboard/{re.escape(board_name)}")
    assert isinstance(board, str) and re.fullmatch(board_form, board), (
        f"CreateLeaderboard answered an Arn not naming leaderboard/{board_name} in this Region "
        f"and account: {board!r}"
    )

    scores = {"pager-a": 0.31, "pager-b": 0.64, "pager-c": 0.92}
    ids = {model: _enter(ctx, sm, board, model, criteria, s) for model, s in scores.items()}
    assert len(set(ids.values())) == 3, (
        f"AddCandidate answered {len(set(ids.values()))} distinct CandidateIds for three candidates"
    )
    expected = [ids["pager-c"], ids["pager-b"], ids["pager-a"]]
    metric = {"CriterionName": _CRITERION, "MetricName": _METRIC}

    def page(order: str, size: int, token: str | None = None) -> dict:
        extra = {"NextToken": token} if token else {}
        return sm.list_candidates(LeaderboardArn=board, SortBy="METRIC", SortMetric=metric,
                                  SortOrder=order, MaxResults=size, **extra)

    _poll(ctx, lambda: [c["CandidateId"] for c in page("DESCENDING", 10)["Items"]],
          lambda got: got == expected, "the three candidates ranking by the metric")

    first = _poll(ctx, lambda: page("DESCENDING", 1),
                  lambda r: [c["CandidateId"] for c in r["Items"]] == expected[:1],
                  "a one-candidate page holding the top-ranked candidate")
    issued = first.get("NextToken")
    assert isinstance(issued, str) and 0 < len(issued) <= 8192, (
        f"the one-candidate page of three carried a NextToken of type {type(issued).__name__} "
        f"and length {len(issued) if isinstance(issued, str) else None}; expected 1 to 8192 characters"
    )
    head_ids = [c["CandidateId"] for c in first["Items"]]
    assert head_ids == expected[:1], (
        f"the first one-candidate page held {head_ids!r}; expected the 0.92 candidate"
    )

    code, message = _refusal(lambda: page("ASCENDING", 1, issued))
    want = ("NextToken does not match the request's leaderboard, sort or filters; "
            "restart listing without a token.")
    assert (code, message) == ("ValidationException", want), (
        f"the issued NextToken under SortOrder ASCENDING answered {(code, message)!r}"
    )

    def resume() -> list:
        walked, token = list(head_ids), issued
        while token and len(walked) <= len(expected):
            nxt = page("DESCENDING", 1, token)
            walked.extend(c["CandidateId"] for c in nxt["Items"])
            token = nxt.get("NextToken")
        return walked

    # The ranked view can answer from a replica that has not caught up; re-walk until it settles.
    walked = _poll(ctx, resume, lambda got: got == expected,
                   "continuing the issued NextToken with the same sorting")
    assert walked == expected, f"the continued walk was {walked!r}, expected {expected!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
