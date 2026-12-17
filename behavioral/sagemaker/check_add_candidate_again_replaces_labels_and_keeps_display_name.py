"""add-candidate-again-replaces-labels-and-keeps-display-name."""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-candidate-again-replaces-labels-and-keeps-display-name"
GROUP = "leaderboard"
SERVICES = ["sagemaker"]

_OWNED = [{"Key": "sim2real", "Value": CHECK}]
_MODEL = "relabel-subject"
_INITIAL_TITLE = "relabel subject v1"
_LATER_TITLE = "relabel subject renamed"
_START_LABELS = {"Stage": "Baseline", "Team": "search"}
_SWAP_LABELS = {"Stage": "Tuned"}
_SCORING = json.dumps({
    "DisplayName": "Grounded answers",
    "CustomBenchmark": {"Scorers": [{"BuiltInEvaluator": "Builtin.Correctness"}]},
    "MetricAggregations": [{"MetricName": "correctness", "Name": "grounded_mean",
                            "AggregationType": "mean", "Direction": "higher_is_better"}],
})


def _delete_quietly_if_gone(undo, *gone: str):
    """Cleanup for ``undo``: the resource's not-found codes mean done, anything else raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _bound(ctx, ask: float) -> float:
    left = ctx.time_left()
    return ask if left is None else max(5.0, min(ask, left - 60.0))


def _await(ctx, read, holds, about: str, ask: float = 240.0):
    """Poll ``read`` until ``holds``; raise naming ``about`` and the last value read."""
    limit = time.monotonic() + _bound(ctx, ask)
    while True:
        value = read()
        if holds(value):
            return value
        if time.monotonic() > limit:
            raise AssertionError(f"{about} never became true; last read {value!r}")
        time.sleep(2)


def _scoring_doc(ctx, sm) -> str:
    """The evaluation-criteria document, in a hub this run owns, that the candidate cites."""
    hub = ctx.unique_name("sim2real-relabel-hub-")
    sm.create_hub(HubName=hub, HubDescription="criteria for a relabelled candidate", Tags=_OWNED)
    ctx.on_cleanup(_delete_quietly_if_gone(lambda: sm.delete_hub(HubName=hub), "ResourceNotFound"))
    ended = _await(ctx, lambda: sm.describe_hub(HubName=hub)["HubStatus"],
                   lambda s: s in ("InService", "CreateFailed"), f"hub {hub} finishing creation")
    assert ended == "InService", f"hub {hub} finished as {ended!r}, expected 'InService'"
    doc = ctx.unique_name("sim2real-relabel-crit-")
    arn = sm.import_hub_content(
        HubName=hub, HubContentName=doc, HubContentType="JsonDoc", HubContentVersion="1.0.0",
        DocumentSchemaVersion="2.0.0",
        HubContentDocument=json.dumps({"SubType": "AWS/EvaluationCriteria", "JsonContent": _SCORING}),
        Tags=_OWNED,
    )["HubContentArn"]
    ctx.on_cleanup(_delete_quietly_if_gone(
        lambda: sm.delete_hub_content(HubName=hub, HubContentType="JsonDoc", HubContentName=doc,
                                      HubContentVersion="1.0.0"),
        "ResourceNotFound"))
    return arn


def _close_board(sm, arn: str) -> None:
    """Delete the leaderboard, waiting while a just-removed candidate still blocks it."""
    for attempt in range(8):
        try:
            sm.delete_leaderboard(Arn=arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 16))


def _summary(sm, board: str, cid: str) -> dict | None:
    token = None
    while True:
        page = sm.list_candidates(LeaderboardArn=board, **({"NextToken": token} if token else {}))
        for item in page["Items"]:
            if item["CandidateId"] == cid:
                return item
        token = page.get("NextToken")
        if not token:
            return None


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Re-adding a candidate with the same configuration keeps its first display name, replaces its
    labels when Labels is sent, keeps them when it is omitted, and clears them for an empty map.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_AddCandidate.html
    """
    sm = ctx.client("sagemaker")
    config = {"CustomerModelConfig": {"ModelRef": _MODEL, "EvalCriteriaArn": _scoring_doc(ctx, sm)}}
    board = sm.create_leaderboard(
        Name=ctx.unique_name("sim2real-relabel-"), Type="CUSTOMER_MODEL", Tags=_OWNED
    )["Arn"]
    ctx.on_cleanup(_delete_quietly_if_gone(lambda: _close_board(sm, board), "ResourceNotFound"))

    def add(step: int, **fields) -> str:
        return sm.add_candidate(
            LeaderboardArn=board, CandidateConfig=config,
            EvaluationResults=[{
                "CriterionName": "grounding", "Metrics": {"grounded_mean": 0.1 * step},
                "Producer": "EXTERNAL", "SourceId": f"relabel-run-{step}",
                "RecordedAt": datetime(2026, 5, 6, 12, step, tzinfo=timezone.utc),
            }],
            **fields,
        )["CandidateId"]

    cid = add(1, DisplayName=_INITIAL_TITLE, Labels=_START_LABELS)
    ctx.on_cleanup(_delete_quietly_if_gone(
        lambda: sm.delete_candidate(LeaderboardArn=board, CandidateId=cid), "ResourceNotFound"))
    start = sm.get_candidate(LeaderboardArn=board, CandidateId=cid)
    assert (start["DisplayName"], start["Labels"]) == (_INITIAL_TITLE, _START_LABELS), (
        f"a new candidate read back as {(start['DisplayName'], start['Labels'])!r}"
    )

    again = add(2, DisplayName=_LATER_TITLE, Labels=_SWAP_LABELS)
    assert again == cid, f"the same configuration produced a second id {again!r} beside {cid!r}"
    swapped = sm.get_candidate(LeaderboardArn=board, CandidateId=cid)
    assert (swapped["DisplayName"], swapped["Labels"]) == (_INITIAL_TITLE, _SWAP_LABELS), (
        f"after a re-add with a new name and labels the candidate read "
        f"{(swapped['DisplayName'], swapped['Labels'])!r}; expected {(_INITIAL_TITLE, _SWAP_LABELS)!r}"
    )

    assert add(3) == cid, "a re-add without Labels landed on another candidate"
    kept = sm.get_candidate(LeaderboardArn=board, CandidateId=cid)
    assert kept["Labels"] == _SWAP_LABELS, (
        f"a re-add without Labels left labels {kept['Labels']!r}, expected {_SWAP_LABELS!r}"
    )

    assert add(4, Labels={}) == cid, "a re-add with empty Labels landed on another candidate"
    cleared = sm.get_candidate(LeaderboardArn=board, CandidateId=cid)
    assert not cleared.get("Labels"), f"an empty Labels map left labels {cleared.get('Labels')!r}"
    runs = sorted(r["SourceId"] for r in cleared["EvaluationResults"])
    assert runs == [f"relabel-run-{i}" for i in range(1, 5)], f"evaluation runs kept: {runs!r}"

    # ListCandidates reflects AddCandidate changes after a short delay.
    listed = _await(ctx, lambda: _summary(sm, board, cid),
                    lambda s: s is not None and not s.get("Labels") and s["DisplayName"] == _INITIAL_TITLE,
                    f"ListCandidates showing {cid} unlabelled under its first name")
    assert listed["DisplayName"] == _INITIAL_TITLE, f"ListCandidates named it {listed['DisplayName']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
