"""retrieval-instruction-version-client-token-returns-first-version."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retrieval-instruction-version-client-token-returns-first-version"
GROUP = "idempotency"
SERVICES = ["bedrock-agent"]

_CONTENT = {"answerFormat": "Reply with a numbered list of the relevant steps."}
_INSTRUCTION_ID = re.compile(r"[a-z0-9]{10}")


def _absent_is_fine(fn):
    """Cleanup in which only ResourceNotFoundException means the resource is gone already."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _until_reviewed(agent, rid: str, budget_s: float = 300.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        got = agent.get_retrieval_instruction(retrievalInstructionId=rid)
        if got["lastTransitionStatus"] != "CREATING":
            assert got["lastTransitionStatus"] == "CREATE_SUCCESSFUL", (
                f"create review ended as {got['lastTransitionStatus']!r}: "
                f"{got.get('lastTransitionStatusReasons')!r}"
            )
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"create review not finished after {budget_s:.0f}s")
        time.sleep(2)


def _listed(agent, rid: str) -> list[str]:
    found = []
    for page in agent.get_paginator("list_retrieval_instruction_versions").paginate(
        retrievalInstructionId=rid
    ):
        found.extend(v["version"] for v in page["retrievalInstructionVersionSummaries"])
    return sorted(found, key=int)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Repeating CreateRetrievalInstructionVersion with the same clientToken returns the version the
    first call made instead of a second one; a fresh token still allocates the next number.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_agent_CreateRetrievalInstructionVersion.html
    """
    agent = ctx.client("bedrock-agent")
    rid = agent.create_retrieval_instruction(
        name=ctx.unique_name("sim2real-ri-tok-"), instruction=_CONTENT, tags={"sim2real": CHECK}
    )["retrievalInstructionId"]
    ctx.on_cleanup(
        _absent_is_fine(lambda: agent.delete_retrieval_instruction(retrievalInstructionId=rid))
    )
    assert _INSTRUCTION_ID.fullmatch(rid), (
        f"a retrieval instruction id is 10 lowercase letters or digits, got {len(rid)} characters"
    )
    _until_reviewed(agent, rid)

    def _cleanup_version(v: str) -> None:
        ctx.on_cleanup(
            _absent_is_fine(
                lambda: agent.delete_retrieval_instruction(
                    retrievalInstructionId=rid, retrievalInstructionVersion=v
                )
            )
        )

    token = uuid.uuid4().hex + "a"
    first = agent.create_retrieval_instruction_version(
        retrievalInstructionId=rid, clientToken=token, description="retry safe"
    )
    _cleanup_version(first["version"])
    again = agent.create_retrieval_instruction_version(
        retrievalInstructionId=rid, clientToken=token, description="retry safe"
    )
    _cleanup_version(again["version"])
    assert first["version"] == "1", f"the first version was numbered {first['version']!r}"
    assert (again["version"], again["createdAt"]) == (first["version"], first["createdAt"]), (
        "a retry with the same clientToken must return the first call's version, got "
        f"{(again['version'], again['createdAt'])!r} after {(first['version'], first['createdAt'])!r}"
    )
    assert _listed(agent, rid) == ["1"], (
        f"the retried call must not create a second version, listing gave {_listed(agent, rid)!r}"
    )

    fresh = agent.create_retrieval_instruction_version(
        retrievalInstructionId=rid, clientToken=uuid.uuid4().hex + "b", description="retry safe"
    )
    _cleanup_version(fresh["version"])
    assert fresh["version"] == "2", f"a new token must allocate version '2', got {fresh['version']!r}"
    assert _listed(agent, rid) == ["1", "2"], f"versions after a fresh token: {_listed(agent, rid)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
