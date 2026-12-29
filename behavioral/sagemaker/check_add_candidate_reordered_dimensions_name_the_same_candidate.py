"""add-candidate-reordered-dimensions-name-the-same-candidate."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-candidate-reordered-dimensions-name-the-same-candidate"
GROUP = "leaderboard"
SERVICES = ["sagemaker"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_SCORED_AT = datetime(2026, 2, 9, 12, 0, tzinfo=timezone.utc)
_CRITERION = "exactness"
_METRIC = "exact_mean"
_ID_FORM = r"[a-zA-Z0-9][a-zA-Z0-9\-]{0,63}"


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and treats only the resource's not-found codes as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(ctx, read, ready, what: str, cap_s: float = 240.0):
    """Read until ``ready(answer)`` holds; raise naming ``what`` and the last answer on timeout."""
    left = ctx.time_left()
    left = cap_s if left is None else left
    deadline = time.monotonic() + max(20.0, min(cap_s, left - 45.0))
    while True:
        answer = read()
        if ready(answer):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold in time; last answer {answer!r}")
        time.sleep(2)


def _criteria_arn(ctx, sm) -> str:
    """Import an evaluation-criteria document into a private hub the check owns; return its ARN."""
    hub = ctx.unique_name("sim2real-lbdim-hub-")
    sm.create_hub(HubName=hub, HubDescription="criteria for candidate scoring", Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda h=hub: sm.delete_hub(HubName=h), "ResourceNotFound"))
    status = _poll(ctx, lambda: sm.describe_hub(HubName=hub)["HubStatus"],
                   lambda s: s in ("InService", "CreateFailed"), f"hub {hub} settling")
    assert status == "InService", f"the hub settled in {status!r}, expected 'InService'"
    doc = {
        "DisplayName": "Exact answers",
        "CustomBenchmark": {"Scorers": [{"BuiltInEvaluator": "Builtin.Correctness"}]},
        "MetricAggregations": [{"MetricName": "correctness", "Name": _METRIC,
                                "AggregationType": "mean", "Direction": "higher_is_better"}],
    }
    name = ctx.unique_name("sim2real-lbdim-crit-")
    arn = sm.import_hub_content(
        HubName=hub, HubContentName=name, HubContentType="JsonDoc", HubContentVersion="1.0.0",
        DocumentSchemaVersion="2.0.0", Tags=_TAG,
        HubContentDocument=json.dumps({"SubType": "AWS/EvaluationCriteria",
                                       "JsonContent": json.dumps(doc)}),
    )["HubContentArn"]
    ctx.on_cleanup(_teardown(
        lambda h=hub, n=name: sm.delete_hub_content(
            HubName=h, HubContentType="JsonDoc", HubContentName=n, HubContentVersion="1.0.0"),
        "ResourceNotFound"))
    form = (rf"arn:aws[a-z-]*:sagemaker:{re.escape(ctx.region)}:{ctx.account}:hub-content/"
            rf"{re.escape(hub)}/JsonDoc/{re.escape(name)}/1\.0\.0")
    assert re.fullmatch(form, arn), f"ImportHubContent answered an ARN of another form: {arn!r}"
    return arn


def _remove_board(sm, arn: str) -> None:
    """Delete a leaderboard, backing off while it still answers ConflictException for candidates."""
    for attempt in range(8):
        try:
            sm.delete_leaderboard(Arn=arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 15))


def _board(ctx, sm) -> str:
    name = ctx.unique_name("sim2real-lbdim-")
    arn = sm.create_leaderboard(Name=name, Type="CUSTOMER_MODEL", Tags=_TAG)["Arn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _remove_board(sm, a), "ResourceNotFound"))
    form = rf"arn:aws[a-z-]*:sagemaker:{re.escape(ctx.region)}:{ctx.account}:leaderboard/{re.escape(name)}"
    assert re.fullmatch(form, arn), f"CreateLeaderboard answered an ARN of another form: {arn!r}"
    return arn


def _knowledge_base(ctx) -> str:
    """A knowledge-base ARN of the documented form in this account and Region."""
    return f"arn:aws:bedrock:{ctx.region}:{ctx.account}:knowledge-base/KBASE00042"


def _submit(sm, board: str, criteria: str, model: str, dims: list, run_id: str) -> dict:
    return sm.add_candidate(
        LeaderboardArn=board,
        CandidateConfig={"CustomerModelConfig": {
            "ModelRef": model, "EvalCriteriaArn": criteria,
            "Dimensions": [{"Key": k, "Value": v} for k, v in dims],
        }},
        EvaluationResults=[{"CriterionName": _CRITERION, "Metrics": {_METRIC: 0.75},
                            "Producer": "EXTERNAL", "SourceId": run_id,
                            "RecordedAt": _SCORED_AT}],
    )


def _accepted(ctx, sm, board: str, criteria: str, model: str, dims: list, run_id: str) -> str:
    """Add a candidate that must be accepted; register its delete and return its id."""
    cid = _submit(sm, board, criteria, model, dims, run_id)["CandidateId"]
    ctx.on_cleanup(_teardown(
        lambda c=cid: sm.delete_candidate(LeaderboardArn=board, CandidateId=c), "ResourceNotFound"))
    assert re.fullmatch(_ID_FORM, cid), f"AddCandidate answered an id of another form: {cid!r}"
    return cid


def _refused(ctx, sm, board: str, criteria: str, model: str, dims: list, run_id: str) -> tuple:
    """The (code, message) AddCandidate refuses with; an acceptance is cleaned up and raises."""
    try:
        answer = _submit(sm, board, criteria, model, dims, run_id)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    cid = answer.get("CandidateId")
    if cid:
        ctx.on_cleanup(_teardown(
            lambda c=cid: sm.delete_candidate(LeaderboardArn=board, CandidateId=c),
            "ResourceNotFound"))
    raise AssertionError(f"AddCandidate accepted dimensions {dims!r}: {answer!r}")


def _on_board(sm, board: str) -> dict:
    """Every listed candidate on the leaderboard, by id, across all pages."""
    found, token = {}, None
    while True:
        page = sm.list_candidates(LeaderboardArn=board, MaxResults=100,
                                  **({"NextToken": token} if token else {}))
        for item in page["Items"]:
            found[item["CandidateId"]] = item
        token = page.get("NextToken")
        if not token:
            return found


def _results(sm, board: str, cid: str) -> list:
    """The candidate's evaluation results, or none while GetCandidate does not see it yet."""
    try:
        return sm.get_candidate(LeaderboardArn=board, CandidateId=cid)["EvaluationResults"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFound":
            return []
        raise


def _dims_of(item: dict) -> dict:
    cfg = item["CandidateConfig"]["CustomerModelConfig"]
    return {d["Key"]: d["Value"] for d in cfg.get("Dimensions", [])}


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A candidate's identity holds its dimensions as a set: the same keys and values in another
    order name the same candidate and extend its results, while a changed value names a new one.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_AddCandidate.html
    """
    sm = ctx.client("sagemaker")
    criteria = _criteria_arn(ctx, sm)
    board = _board(ctx, sm)
    kb = _knowledge_base(ctx)

    first = _accepted(ctx, sm, board, criteria, "ordered-model",
                      [("RAG_KNOWLEDGE_BASE_ARN", kb), ("RAG_NUMBER_OF_RESULTS", "6")], "run-ab")
    swapped = _accepted(ctx, sm, board, criteria, "ordered-model",
                        [("RAG_NUMBER_OF_RESULTS", "6"), ("RAG_KNOWLEDGE_BASE_ARN", kb)], "run-ba")
    assert swapped == first, (
        f"reordered dimensions named candidate {swapped!r}, expected the existing {first!r}"
    )
    other = _accepted(ctx, sm, board, criteria, "ordered-model",
                      [("RAG_KNOWLEDGE_BASE_ARN", kb), ("RAG_NUMBER_OF_RESULTS", "7")], "run-seven")
    assert other != first, f"a changed dimension value kept candidate id {other!r}"

    history = _poll(
        ctx, lambda: _results(sm, board, first),
        lambda h: len(h) >= 2, "both results on the reordered candidate")
    sources = sorted(r.get("SourceId") for r in history)
    assert sources == ["run-ab", "run-ba"], (
        f"the reordered candidate holds results from runs {sources!r}, expected run-ab and run-ba"
    )
    listed = _poll(ctx, lambda: _on_board(sm, board), lambda b: {first, other} <= set(b),
                   "both candidates listed")
    assert set(listed) == {first, other}, (
        f"the leaderboard lists {sorted(listed)!r}, expected exactly {sorted({first, other})!r}"
    )
    counts = {c: _dims_of(listed[c])["RAG_NUMBER_OF_RESULTS"] for c in (first, other)}
    assert counts == {first: "6", other: "7"}, f"the listed result counts are {counts!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
