"""list-batch-evaluations-pages-to-the-last-without-repeat-or-loss."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-batch-evaluations-pages-to-the-last-without-repeat-or-loss"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore"]

_PAGE = 2
# Far above any listing a sandbox holds; it only stops a token that never runs out.
_MAX_PAGES = 500
_SETTLED = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED")


def _gone_log_group(logs, name: str):
    def undo() -> None:
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return undo


def _retire(agentcore, evaluation_id: str):
    """Stop the evaluation, wait for a settled status, delete it and wait until it reads as gone."""
    def undo() -> None:
        try:
            agentcore.stop_batch_evaluation(batchEvaluationId=evaluation_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            if exc.response["Error"]["Code"] != "ConflictException":
                raise
        deadline = time.monotonic() + 180
        deleted = False
        while time.monotonic() < deadline:
            try:
                status = agentcore.get_batch_evaluation(batchEvaluationId=evaluation_id)["status"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if not deleted and status in _SETTLED:
                agentcore.delete_batch_evaluation(batchEvaluationId=evaluation_id)
                deleted = True
            time.sleep(2)
        raise AssertionError(f"batch evaluation still readable 180s into its teardown ({status})")
    return undo


def _traverse(agentcore) -> list[list[str]]:
    """Every page of ListBatchEvaluations at two per page, until a page carries no nextToken."""
    pages: list[list[str]] = []
    kwargs = {"maxResults": _PAGE}
    for _ in range(_MAX_PAGES):
        page = agentcore.list_batch_evaluations(**kwargs)
        pages.append([e["batchEvaluationId"] for e in page["batchEvaluations"]])
        token = page.get("nextToken")
        if not token:
            return pages
        kwargs["nextToken"] = token
    raise AssertionError(
        f"ListBatchEvaluations still issued a nextToken after {_MAX_PAGES} pages of {_PAGE}"
    )


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListBatchEvaluations hands back a nextToken that leads to the next page until a last page
    without one, holding each evaluation the check started exactly once and no page over maxResults.
    """
    agentcore = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")

    group = ctx.unique_name("/sim2real/agentcore-pages-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_log_group(logs, group))

    stem = "simrealpg" + ctx.unique_name("").replace("-", "")[-14:]
    own: list[str] = []
    for label in ("alpha", "bravo", "charlie"):
        started = agentcore.start_batch_evaluation(
            batchEvaluationName=f"{stem}{label}",
            dataSourceConfig={
                "cloudWatchLogs": {"serviceNames": ["sim2real-pages"], "logGroupNames": [group]}
            },
            evaluators=[{"evaluatorId": "Builtin.Helpfulness"}],
            tags={"sim2real": CHECK},
        )
        evaluation_id = started["batchEvaluationId"]
        ctx.on_cleanup(_retire(agentcore, evaluation_id))
        own.append(evaluation_id)

    for _ in range(10):
        pages = _traverse(agentcore)
        listed = [i for page in pages for i in page]
        if all(i in listed for i in own):
            break
        time.sleep(2)

    missing = [i for i in own if i not in listed]
    assert not missing, f"{len(missing)} of the 3 started evaluations were on no page"
    repeats = {i: listed.count(i) for i in own if listed.count(i) != 1}
    assert not repeats, f"started evaluations listed more than once: counts {sorted(repeats.values())!r}"
    assert len(listed) == len(set(listed)), (
        f"{len(listed) - len(set(listed))} entries repeated across {len(pages)} pages"
    )
    oversized = [len(p) for p in pages if len(p) > _PAGE]
    assert not oversized, f"pages exceeded maxResults={_PAGE}: sizes {oversized!r}"
    assert len(pages) >= 2, (
        f"3 evaluations at {_PAGE} per page came back on {len(pages)} page(s), so no nextToken was "
        "issued or followed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
