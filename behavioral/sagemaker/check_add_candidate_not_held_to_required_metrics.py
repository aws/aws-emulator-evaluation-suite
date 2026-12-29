"""add-candidate-not-held-to-required-metrics."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-candidate-not-held-to-required-metrics"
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
    hub = ctx.unique_name("sim2real-lbreq-hub-")
    sm.create_hub(HubName=hub, HubDescription="criteria for a sorted leaderboard", Tags=_OWNER_TAG)
    ctx.on_cleanup(_teardown(lambda: sm.delete_hub(HubName=hub), "ResourceNotFound"))
    state = _poll(ctx, lambda: sm.describe_hub(HubName=hub)["HubStatus"],
                  lambda s: s not in ("Creating", "Updating"), f"hub {hub} settling")
    assert state == "InService", f"the hub settled in {state!r}, expected 'InService'"
    doc_name = ctx.unique_name("sim2real-lbreq-doc-")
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


def _listed(sm, board: str, **query) -> list:
    out, token = [], None
    while True:
        page = sm.list_candidates(LeaderboardArn=board, **query, **({"NextToken": token} if token else {}))
        out.extend(c["CandidateId"] for c in page["Items"])
        token = page.get("NextToken")
        if not token:
            return out


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """AddCandidate does not hold results to the leaderboard's RequiredMetrics: a candidate lacking
    one is stored and listed, but a ranking by that metric leaves it out and ranks the one reporting it.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_CreateLeaderboard.html
    """
    sm = ctx.client("sagemaker")
    criteria = _criteria_doc(ctx, sm)
    board_name = ctx.unique_name("sim2real-lbreq-")
    required = [{"CriterionName": _CRITERION, "MetricNames": [_METRIC]}]
    board = sm.create_leaderboard(Name=board_name, Type="CUSTOMER_MODEL", Tags=_OWNER_TAG,
                                  RequiredMetrics=required)["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_board(sm, board), "ResourceNotFound"))
    board_form = (rf"arn:aws(-cn|-us-gov)?:sagemaker:{re.escape(ctx.region)}:{ctx.account}:"
                  rf"leaderboard/{re.escape(board_name)}")
    assert isinstance(board, str) and re.fullmatch(board_form, board), (
        f"CreateLeaderboard answered an Arn not naming leaderboard/{board_name} in this Region "
        f"and account: {board!r}"
    )

    stored_rule = sm.get_leaderboard(Arn=board).get("RequiredMetrics")
    assert stored_rule == required, f"GetLeaderboard returned RequiredMetrics {stored_rule!r}"

    lacking = sm.add_candidate(
        LeaderboardArn=board, DisplayName="no-required-metric",
        CandidateConfig={"CustomerModelConfig": {"ModelRef": "no-required-metric",
                                                 "EvalCriteriaArn": criteria}},
        EvaluationResults=[{"CriterionName": _CRITERION, "Metrics": {"latency_p90": 1.25},
                            "Producer": "EXTERNAL", "SourceId": "partial-eval",
                            "RecordedAt": _SCORED_AT}],
    )["CandidateId"]
    ctx.on_cleanup(_teardown(lambda: sm.delete_candidate(LeaderboardArn=board, CandidateId=lacking),
                             "ResourceNotFound"))
    assert isinstance(lacking, str) and _CANDIDATE_ID.fullmatch(lacking), (
        f"AddCandidate answered a CandidateId outside its model pattern: {lacking!r}"
    )
    reporting = _enter(ctx, sm, board, "with-required-metric", criteria, 0.73)
    assert reporting != lacking, "AddCandidate answered the same CandidateId for both candidates"

    held = sm.get_candidate(LeaderboardArn=board, CandidateId=lacking)["EvaluationResults"]
    metrics = [r["Metrics"] for r in held]
    assert metrics == [{"latency_p90": 1.25}], (
        f"the candidate without the required metric holds metrics {metrics!r}"
    )

    everyone = _poll(ctx, lambda: set(_listed(sm, board)), lambda got: len(got) == 2,
                     "both candidates in the listing without SortBy")
    assert everyone == {lacking, reporting}, f"the listing without SortBy held {sorted(everyone)!r}"

    ranked = _poll(ctx, lambda: _listed(sm, board, SortBy="METRIC", SortOrder="DESCENDING",
                                        SortMetric={"CriterionName": _CRITERION,
                                                    "MetricName": _METRIC}),
                   lambda got: reporting in got, "the reporting candidate in the metric ranking")
    assert ranked == [reporting], (
        f"ranking by the required metric listed {ranked!r}; expected only the candidate reporting it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
