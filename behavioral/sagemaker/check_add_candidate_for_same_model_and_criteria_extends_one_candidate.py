"""add-candidate-for-same-model-and-criteria-extends-one-candidate."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-candidate-for-same-model-and-criteria-extends-one-candidate"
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


def _criteria(ctx, sm) -> str:
    """A hub of the check's own holding one evaluation-criteria document; returns its ARN."""
    hub = ctx.unique_name("sim2real-behav-hub-")
    sm.create_hub(HubName=hub, HubDescription="evaluation criteria for a leaderboard", Tags=_TAGS)
    ctx.on_cleanup(_teardown(lambda: sm.delete_hub(HubName=hub), "ResourceNotFound"))
    _until(ctx, lambda: sm.describe_hub(HubName=hub)["HubStatus"],
           lambda s: s in ("InService", "CreateFailed"), f"hub {hub} reaching InService")
    status = sm.describe_hub(HubName=hub)["HubStatus"]
    assert status == "InService", f"hub ended in {status!r}, expected 'InService'"
    name = ctx.unique_name("sim2real-behav-crit-")
    doc = json.dumps({"SubType": "AWS/EvaluationCriteria", "JsonContent": _CRITERIA_JSON})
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


def _listed(sm, board: str) -> list:
    items, token = [], None
    while True:
        page = sm.list_candidates(LeaderboardArn=board, **({"NextToken": token} if token else {}))
        items.extend(page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return items


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A second AddCandidate for the same model and evaluation criteria adds its run to the
    existing candidate rather than minting another, while a different model gets its own.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/dg/sagemaker-customer-leaderboard.html
    """
    sm = ctx.client("sagemaker")
    criteria = _criteria(ctx, sm)
    board = _leaderboard(ctx, sm)

    first = _add(ctx, sm, board, "model-gamma", criteria, 0.6, "gamma-run-1", _FIRST_RUN)
    again = _add(ctx, sm, board, "model-gamma", criteria, 0.8, "gamma-run-2", _SECOND_RUN)
    assert again == first, (
        f"a second run for the same model and criteria minted a new candidate {again!r}, not {first!r}"
    )
    other = _add(ctx, sm, board, "model-delta", criteria, 0.7, "delta-run-1", _FIRST_RUN)
    assert other != first, f"a different model reused candidate id {other!r}"

    got = sm.get_candidate(LeaderboardArn=board, CandidateId=first)
    runs = sorted((r["SourceId"], r["Metrics"]["correctness_mean"]) for r in got["EvaluationResults"])
    assert runs == [("gamma-run-1", 0.6), ("gamma-run-2", 0.8)], (
        f"GetCandidate holds evaluation runs {runs!r}, expected both runs of model-gamma"
    )
    assert got["CandidateConfig"]["CustomerModelConfig"]["ModelRef"] == "model-gamma", (
        f"GetCandidate config is {got['CandidateConfig']!r}"
    )

    items = _until(ctx, lambda: _listed(sm, board), lambda xs: len(xs) == 2,
                   "ListCandidates showing both candidates")
    by_id = {c["CandidateId"]: c for c in items}
    assert set(by_id) == {first, other}, f"ListCandidates returned ids {sorted(by_id)!r}"
    latest = [(r["SourceId"], r["Metrics"]["correctness_mean"]) for r in by_id[first]["EvaluationResults"]]
    assert latest == [("gamma-run-2", 0.8)], (
        f"the listed summary of model-gamma carries runs {latest!r}, expected only its most recent run"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
