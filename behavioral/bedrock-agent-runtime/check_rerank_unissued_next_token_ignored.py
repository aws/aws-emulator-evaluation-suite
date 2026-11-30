"""rerank-unissued-next-token-ignored."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "rerank-unissued-next-token-ignored"
GROUP = "pagination"
SERVICES = ["bedrock-agent-runtime"]

_PASSAGES = (
    "The lighthouse keeper logs the tide height every six hours.",
    "Sourdough starter needs flour and water fed to it daily.",
    "Glaciers carve U-shaped valleys as they move downhill.",
)
_QUESTION = "How are U-shaped valleys formed?"
# Well-formed by the modelled pattern (no whitespace, 1..2048 chars) yet never handed out by AWS.
_FORGED_TOKEN = "cGFnZS1jdXJzb3ItNDI0Mg=="


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Rerank answers a request carrying a nextToken it never issued as it answers the untokened
    request: every source ranked once, the matching passage first, and no nextToken."""
    rt = ctx.client("bedrock-agent-runtime")
    model_arn = f"arn:aws:bedrock:{ctx.region}::foundation-model/amazon.rerank-v1:0"

    request = {
        "queries": [{"type": "TEXT", "textQuery": {"text": _QUESTION}}],
        "sources": [
            {"type": "INLINE", "inlineDocumentSource": {"type": "TEXT", "textDocument": {"text": p}}}
            for p in _PASSAGES
        ],
        "rerankingConfiguration": {
            "type": "BEDROCK_RERANKING_MODEL",
            "bedrockRerankingConfiguration": {
                "numberOfResults": len(_PASSAGES),
                "modelConfiguration": {"modelArn": model_arn},
            },
        },
    }

    baseline = rt.rerank(**request)
    order = [r["index"] for r in baseline["results"]]
    assert sorted(order) == list(range(len(_PASSAGES))), (
        f"expected each of the {len(_PASSAGES)} sources ranked exactly once, got indices {order!r}"
    )
    assert order[0] == 2, f"expected the glacier passage (index 2) ranked first, got order {order!r}"
    assert "nextToken" not in baseline, (
        f"all {len(_PASSAGES)} results fit one page, yet a nextToken came back: "
        f"{baseline.get('nextToken')!r}"
    )

    forged = rt.rerank(**request, nextToken=_FORGED_TOKEN)
    forged_order = [r["index"] for r in forged["results"]]
    assert sorted(forged_order) == sorted(order), (
        f"with an unissued nextToken every source must still be ranked once, as without it "
        f"({sorted(order)!r}), got indices {forged_order!r}"
    )
    assert forged_order[0] == 2, (
        f"with an unissued nextToken the glacier passage (index 2) must still rank first, "
        f"got order {forged_order!r}"
    )
    assert "nextToken" not in forged, (
        f"the tokened request must not hand out a further page, got nextToken {forged.get('nextToken')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
