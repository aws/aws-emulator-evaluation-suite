"""list-evaluators-two-item-pages-cover-each-created-evaluator-once."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-evaluators-two-item-pages-cover-each-created-evaluator-once"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore-control"]

_JUDGE_MODEL = "global.amazon.nova-2-lite-v1:0"
_PAGE = 2
_PAGE_CAP = 60


def _judge_config(topic: str) -> dict:
    """An LLM-as-a-judge configuration with a two-point numerical scale."""
    return {
        "llmAsAJudge": {
            "instructions": f"Score whether the reply addresses {topic}.\n\nContext: {{context}}",
            "modelConfig": {"bedrockEvaluatorModelConfig": {"modelId": _JUDGE_MODEL}},
            "ratingScale": {
                "numerical": [
                    {"label": "off_topic", "value": 0.0, "definition": f"Ignores {topic}"},
                    {"label": "on_topic", "value": 1.0, "definition": f"Addresses {topic}"},
                ]
            },
        }
    }


def _drop_evaluator(bac, evaluator_id: str) -> None:
    """Delete one evaluator; only its own not-found code means it is already gone."""
    try:
        bac.delete_evaluator(evaluatorId=evaluator_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _walk(bac, page_size: int | None) -> list[list[str]]:
    """Every page of ListEvaluators as a list of evaluator ids, following nextToken to the end."""
    pages: list[list[str]] = []
    token = None
    while True:
        kwargs = {}
        if page_size is not None:
            kwargs["maxResults"] = page_size
        if token:
            kwargs["nextToken"] = token
        resp = bac.list_evaluators(**kwargs)
        pages.append([e["evaluatorId"] for e in resp["evaluators"]])
        token = resp.get("nextToken")
        if not token:
            return pages
        if len(pages) >= _PAGE_CAP:
            raise AssertionError(f"ListEvaluators still issued a nextToken after {_PAGE_CAP} pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListEvaluators walked two items at a time returns each created evaluator exactly once,
    no page exceeds maxResults, and the paged walk holds the same own evaluators as a default walk.
    """
    bac = ctx.client("bedrock-agentcore-control")
    own: list[str] = []
    for topic in ("billing", "shipping", "returns"):
        name = ctx.unique_name(f"sim2real_pg_{topic}_").replace("-", "_")[:48]
        created = bac.create_evaluator(
            evaluatorName=name,
            evaluatorConfig=_judge_config(topic),
            level="TRACE",
            tags={"sim2real": CHECK},
        )
        evaluator_id = created["evaluatorId"]
        ctx.on_cleanup(lambda eid=evaluator_id: _drop_evaluator(bac, eid))
        assert re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]{0,99}-[a-zA-Z0-9]{10}", evaluator_id), (
            f"evaluatorId has an unexpected shape ({len(evaluator_id)} characters)"
        )
        assert created["evaluatorArn"] == (
            f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:evaluator/{evaluator_id}"
        ), "evaluatorArn is not evaluator/<evaluatorId> in this account and Region"
        own.append(evaluator_id)
    wanted = set(own)

    deadline = time.monotonic() + 120.0
    while True:
        default_ids = [i for page in _walk(bac, None) for i in page]
        if wanted <= set(default_ids):
            break
        if time.monotonic() > deadline:
            missing = sorted(wanted - set(default_ids))
            raise AssertionError(f"{len(missing)} created evaluator(s) never listed: {missing!r}")
        time.sleep(2.0)

    paged = _walk(bac, _PAGE)
    oversized = [len(p) for p in paged if len(p) > _PAGE]
    assert not oversized, f"pages longer than maxResults={_PAGE}: sizes {oversized!r}"
    flat = [i for page in paged for i in page]
    repeated = sorted({i for i in flat if flat.count(i) > 1})
    assert not repeated, f"evaluator ids listed on more than one page: {repeated!r}"
    seen_own = [i for i in flat if i in wanted]
    assert sorted(seen_own) == sorted(own), (
        f"the paged walk listed own evaluators {sorted(seen_own)!r}, expected each of {sorted(own)!r} once"
    )
    assert len(paged) >= 2, (
        f"three own evaluators fit on {len(paged)} page(s) of maxResults={_PAGE}; nextToken was never issued"
    )
    assert {i for i in default_ids if i in wanted} == {i for i in flat if i in wanted}, (
        "the default walk and the two-item walk disagree on which own evaluators exist"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
