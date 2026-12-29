"""add-candidate-unsupported-dimension-key-rejected."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-candidate-unsupported-dimension-key-rejected"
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


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """AddCandidate refuses a dimension key outside the documented set with ValidationException
    naming the supported keys, stores nothing for it, and accepts the same model with supported keys.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_LeaderboardCustomerModelConfig.html
    """
    sm = ctx.client("sagemaker")
    criteria = _criteria_arn(ctx, sm)
    board = _board(ctx, sm)
    kb = _knowledge_base(ctx)

    control = _accepted(ctx, sm, board, criteria, "control-model",
                        [("RAG_KNOWLEDGE_BASE_ARN", kb), ("RAG_NUMBER_OF_RESULTS", "8")], "run-ctl")

    got = _refused(ctx, sm, board, criteria, "probe-model", [("RAG_TOP_K", "8")], "run-bad")
    supported = ("RAG_KNOWLEDGE_BASE_ARN, RAG_PROMPT_TEMPLATE_ARN, RAG_NUMBER_OF_RESULTS, "
                 "RAG_KNOWLEDGE_BASE_LAST_MODIFIED_TIME, PROMPT_TEMPLATE_ARN")
    assert got == ("ValidationException",
                   f"Unsupported dimension key: RAG_TOP_K. Supported keys: {supported}."), (
        f"an unsupported dimension key was answered {got!r}"
    )

    # The same model under supported keys is a legal neighbour and must be accepted.
    fixed = _accepted(ctx, sm, board, criteria, "probe-model",
                      [("RAG_KNOWLEDGE_BASE_ARN", kb), ("RAG_NUMBER_OF_RESULTS", "8")], "run-fix")
    assert fixed != control, (
        f"two models under the same dimensions shared one candidate id {fixed!r}"
    )

    listed = _poll(ctx, lambda: _on_board(sm, board), lambda b: {control, fixed} <= set(b),
                   "both accepted candidates listed")
    assert set(listed) == {control, fixed}, (
        f"the leaderboard lists {sorted(listed)!r}, expected only the two accepted candidates"
    )
    for cid in (control, fixed):
        assert "RAG_TOP_K" not in _dims_of(listed[cid]), (
            f"candidate {cid!r} stores the refused key: {_dims_of(listed[cid])!r}"
        )
    history = _poll(ctx, lambda: _results(sm, board, fixed), bool, "the fixed candidate's result")
    sources = [r.get("SourceId") for r in history]
    assert sources == ["run-fix"], (
        f"the model's candidate holds results from runs {sources!r}, expected only 'run-fix'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
