"""delete-candidate-discards-its-evaluation-history."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-candidate-discards-its-evaluation-history"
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


def _refusal(fn, cid: str) -> tuple:
    """The (code, message) ``fn`` is refused with, ``cid`` masked as ``<id>``; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"].replace(cid, "<id>")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _listed_ids(sm, board: str) -> set:
    ids, token = set(), None
    while True:
        page = sm.list_candidates(LeaderboardArn=board, **({"NextToken": token} if token else {}))
        ids.update(c["CandidateId"] for c in page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return ids


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteCandidate removes the candidate and every evaluation run it held: the id is no longer
    readable or deletable, its neighbour is untouched, and re-adding the model starts a fresh history.
    """
    sm = ctx.client("sagemaker")
    criteria = _criteria(ctx, sm)
    board = _leaderboard(ctx, sm)

    doomed = _add(ctx, sm, board, "model-eta", criteria, 0.6, "eta-run-1", _FIRST_RUN)
    same = _add(ctx, sm, board, "model-eta", criteria, 0.7, "eta-run-2", _SECOND_RUN)
    assert same == doomed, f"the second run of model-eta landed on {same!r}, not {doomed!r}"
    kept = _add(ctx, sm, board, "model-theta", criteria, 0.65, "theta-run-1", _FIRST_RUN)
    _until(ctx, lambda: _listed_ids(sm, board), lambda ids: ids == {doomed, kept},
           "ListCandidates showing both candidates")

    reply = sm.delete_candidate(LeaderboardArn=board, CandidateId=doomed)
    assert {k: v for k, v in reply.items() if k != "ResponseMetadata"} == {}, (
        f"DeleteCandidate answered {reply!r}, expected an empty body"
    )
    gone = ("ResourceNotFound", "Candidate not found: <id>")
    got = _refusal(lambda: sm.get_candidate(LeaderboardArn=board, CandidateId=doomed), doomed)
    assert got == gone, f"GetCandidate on the deleted candidate answered {got!r}, expected {gone!r}"
    again = _refusal(lambda: sm.delete_candidate(LeaderboardArn=board, CandidateId=doomed), doomed)
    assert again == gone, f"a second DeleteCandidate answered {again!r}, expected {gone!r}"

    neighbour = sm.get_candidate(LeaderboardArn=board, CandidateId=kept)
    assert [r["SourceId"] for r in neighbour["EvaluationResults"]] == ["theta-run-1"], (
        f"the untouched candidate now holds {neighbour['EvaluationResults']!r}"
    )
    _until(ctx, lambda: _listed_ids(sm, board), lambda ids: ids == {kept},
           "ListCandidates dropping the deleted candidate")

    fresh = _add(ctx, sm, board, "model-eta", criteria, 0.4, "eta-run-3", _FIRST_RUN)
    history = sm.get_candidate(LeaderboardArn=board, CandidateId=fresh)["EvaluationResults"]
    runs = [(r["SourceId"], r["Metrics"]["correctness_mean"]) for r in history]
    assert runs == [("eta-run-3", 0.4)], (
        f"the re-added model-eta carries runs {runs!r}, expected only the run added after deletion"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
