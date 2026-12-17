"""list-candidates-metric-ranking-follows-each-candidates-latest-run."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-candidates-metric-ranking-follows-each-candidates-latest-run"
GROUP = "leaderboard"
SERVICES = ["sagemaker"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_FIRST_RUN = datetime(2026, 1, 5, 9, 0, tzinfo=timezone.utc)
_SECOND_RUN = datetime(2026, 1, 5, 11, 0, tzinfo=timezone.utc)
_CRITERIA_JSON = json.dumps({
    "DisplayName": "Answer correctness",
    "CustomBenchmark": {"Scorers": [{"BuiltInEvaluator": "Builtin.Correctness"}]},
    "MetricAggregations": [{"MetricName": "correctness", "Name": "correctness_mean",
                            "AggregationType": "mean", "Direction": "higher_is_better"}],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_limit(ctx, floor_s: float = 30.0) -> float:
    left = ctx.time_left()
    return max(floor_s, (left if left is not None else 240.0) - 30.0)


def _until(ctx, read, done, what: str):
    """Poll ``read()`` until ``done(result)``; raise naming ``what`` and the last answer."""
    deadline = time.monotonic() + _wait_limit(ctx)
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last answer {result!r}")
        time.sleep(2)


def _hub(ctx, sm) -> str:
    """A hub of the check's own, InService."""
    hub = ctx.unique_name("sim2real-behav-hub-")
    sm.create_hub(HubName=hub, HubDescription="evaluation criteria for a leaderboard", Tags=_TAGS)
    ctx.on_cleanup(_teardown(lambda: sm.delete_hub(HubName=hub), "ResourceNotFound"))
    status = _until(ctx, lambda: sm.describe_hub(HubName=hub)["HubStatus"],
                    lambda s: s in ("InService", "CreateFailed"), f"hub {hub} reaching InService")
    assert status == "InService", f"hub ended in {status!r}, expected 'InService'"
    return hub


def _criteria(ctx, sm, hub: str, title: str) -> str:
    """One evaluation-criteria document in ``hub``; returns its hub-content ARN."""
    name = ctx.unique_name("sim2real-behav-crit-")
    body = json.loads(_CRITERIA_JSON)
    body["DisplayName"] = title
    doc = json.dumps({"SubType": "AWS/EvaluationCriteria", "JsonContent": json.dumps(body)})
    arn = sm.import_hub_content(
        HubName=hub, HubContentName=name, HubContentType="JsonDoc", HubContentVersion="1.0.0",
        DocumentSchemaVersion="2.0.0", HubContentDocument=doc, Tags=_TAGS,
    )["HubContentArn"]
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_hub_content(HubName=hub, HubContentType="JsonDoc",
                                      HubContentName=name, HubContentVersion="1.0.0"),
        "ResourceNotFound"))
    expected = rf"^arn:aws[a-z-]*:sagemaker:{ctx.region}:{ctx.account}:hub-content/{hub}/JsonDoc/{name}/1\.0\.0$"
    assert re.match(expected, arn), f"ImportHubContent returned an ARN of the wrong form: {arn!r}"
    return arn


def _delete_board(sm, arn: str) -> None:
    """Delete a leaderboard, waiting out a ConflictException while its candidates are removed."""
    for attempt in range(8):
        try:
            sm.delete_leaderboard(Arn=arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 15))


def _leaderboard(ctx, sm) -> str:
    name = ctx.unique_name("sim2real-behav-lb-")
    arn = sm.create_leaderboard(Name=name, Type="CUSTOMER_MODEL", Tags=_TAGS)["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_board(sm, arn), "ResourceNotFound"))
    expected = rf"^arn:aws[a-z-]*:sagemaker:{ctx.region}:{ctx.account}:leaderboard/{name}$"
    assert re.match(expected, arn), f"CreateLeaderboard returned an ARN of the wrong form: {arn!r}"
    return arn


def _add(ctx, sm, board: str, model: str, criteria: str, score: float, run_id: str, at) -> str:
    cid = sm.add_candidate(
        LeaderboardArn=board, DisplayName=model,
        CandidateConfig={"CustomerModelConfig": {"ModelRef": model, "EvalCriteriaArn": criteria}},
        EvaluationResults=[{"CriterionName": "answer-correctness", "Metrics": {"correctness_mean": score},
                            "Producer": "EXTERNAL", "SourceId": run_id, "RecordedAt": at}],
    )["CandidateId"]
    assert re.match(r"^[a-zA-Z0-9][a-zA-Z0-9\-]{0,63}$", cid), f"AddCandidate returned id {cid!r}"
    ctx.on_cleanup(_teardown(lambda: sm.delete_candidate(LeaderboardArn=board, CandidateId=cid),
                             "ResourceNotFound"))
    return cid


def _ranked(sm, board: str, criteria: str, order: str) -> list:
    """Candidate ids evaluated against ``criteria``, ranked by correctness_mean in ``order``."""
    ids, token = [], None
    while True:
        extra = {"NextToken": token} if token else {}
        page = sm.list_candidates(
            LeaderboardArn=board, Filters={"EvalCriteriaArn": criteria}, SortBy="METRIC",
            SortMetric={"CriterionName": "answer-correctness", "MetricName": "correctness_mean"},
            SortOrder=order, **extra)
        ids.extend(c["CandidateId"] for c in page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return ids


def _all_ids(sm, board: str) -> set:
    ids, token = set(), None
    while True:
        page = sm.list_candidates(LeaderboardArn=board, **({"NextToken": token} if token else {}))
        ids.update(c["CandidateId"] for c in page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return ids


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListCandidates ranks by each candidate's most recent run, so a newer, lower score moves a
    candidate down, and a criteria filter leaves out candidates scored against other criteria.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/dg/sagemaker-customer-leaderboard.html
    """
    sm = ctx.client("sagemaker")
    hub = _hub(ctx, sm)
    quality = _criteria(ctx, sm, hub, "Answer correctness")
    other_bar = _criteria(ctx, sm, hub, "Answer correctness, strict")
    board = _leaderboard(ctx, sm)

    alpha = _add(ctx, sm, board, "model-alpha", quality, 0.9, "alpha-run-1", _FIRST_RUN)
    beta = _add(ctx, sm, board, "model-beta", quality, 0.8, "beta-run-1", _FIRST_RUN)
    elsewhere = _add(ctx, sm, board, "model-zeta", other_bar, 0.99, "zeta-run-1", _FIRST_RUN)

    before = _until(ctx, lambda: _ranked(sm, board, quality, "DESCENDING"), lambda ids: len(ids) == 2,
                    "the criteria-filtered ranking listing two candidates")
    assert before == [alpha, beta], (
        f"descending ranking was {before!r}, expected model-alpha (0.9) ahead of model-beta (0.8)"
    )

    rerun = _add(ctx, sm, board, "model-alpha", quality, 0.5, "alpha-run-2", _SECOND_RUN)
    assert rerun == alpha, f"a newer run of model-alpha landed on candidate {rerun!r}, not {alpha!r}"
    after = _until(ctx, lambda: _ranked(sm, board, quality, "DESCENDING"),
                   lambda ids: ids == [beta, alpha],
                   "model-beta (0.8) ranking ahead of model-alpha's newer 0.5")
    rising = _ranked(sm, board, quality, "ASCENDING")
    assert rising == [alpha, beta], f"ascending ranking was {rising!r}, expected the reverse of {after!r}"

    everyone = _until(ctx, lambda: _all_ids(sm, board), lambda ids: len(ids) == 3,
                      "the unfiltered listing showing all three candidates")
    assert everyone == {alpha, beta, elsewhere}, f"unfiltered listing held {sorted(everyone)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
