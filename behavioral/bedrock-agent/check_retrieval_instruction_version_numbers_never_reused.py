"""retrieval-instruction-version-numbers-never-reused."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retrieval-instruction-version-numbers-never-reused"
GROUP = "versioning"
SERVICES = ["bedrock-agent"]

_CONTENT = {"persona": "A plain-spoken assistant for a public library help desk."}
_INSTRUCTION_ID = re.compile(r"[a-z0-9]{10}")


def _code_and_message(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to fail but returned {result!r}")


def _ignore_missing(fn):
    """Cleanup returning quietly only when the target is already gone."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _reviewed(agent, rid: str, budget_s: float = 300.0) -> None:
    """Wait for the create review to finish; raise unless it succeeded."""
    deadline = time.monotonic() + budget_s
    while True:
        state = agent.get_retrieval_instruction(retrievalInstructionId=rid)
        if state["lastTransitionStatus"] != "CREATING":
            assert state["lastTransitionStatus"] == "CREATE_SUCCESSFUL", (
                f"review finished as {state['lastTransitionStatus']!r}: "
                f"{state.get('lastTransitionStatusReasons')!r}"
            )
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"review still CREATING after {budget_s:.0f}s")
        time.sleep(2)


def _versions(agent, rid: str) -> list[str]:
    out = []
    for page in agent.get_paginator("list_retrieval_instruction_versions").paginate(
        retrievalInstructionId=rid
    ):
        out.extend(v["version"] for v in page["retrievalInstructionVersionSummaries"])
    return sorted(out, key=int)


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Version numbers are allocated monotonically and never reused: after version 2 is deleted the
    next version is 3, version 2 stays unreadable, and latestVersion names the newest one left.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_agent_CreateRetrievalInstructionVersion.html
    """
    agent = ctx.client("bedrock-agent")
    rid = agent.create_retrieval_instruction(
        name=ctx.unique_name("sim2real-ri-num-"), instruction=_CONTENT, tags={"sim2real": CHECK}
    )["retrievalInstructionId"]
    ctx.on_cleanup(
        _ignore_missing(lambda: agent.delete_retrieval_instruction(retrievalInstructionId=rid))
    )
    assert _INSTRUCTION_ID.fullmatch(rid), (
        f"a retrieval instruction id is 10 lowercase letters or digits, got {len(rid)} characters"
    )
    _reviewed(agent, rid)

    numbers = []
    for _ in range(2):
        made = agent.create_retrieval_instruction_version(retrievalInstructionId=rid)["version"]
        ctx.on_cleanup(
            _ignore_missing(
                lambda v=made: agent.delete_retrieval_instruction(
                    retrievalInstructionId=rid, retrievalInstructionVersion=v
                )
            )
        )
        numbers.append(made)
    assert numbers == ["1", "2"], f"two versions of a new instruction were numbered {numbers!r}"

    agent.delete_retrieval_instruction(retrievalInstructionId=rid, retrievalInstructionVersion="2")
    third = agent.create_retrieval_instruction_version(retrievalInstructionId=rid)["version"]
    ctx.on_cleanup(
        _ignore_missing(
            lambda: agent.delete_retrieval_instruction(
                retrievalInstructionId=rid, retrievalInstructionVersion=third
            )
        )
    )
    assert third == "3", f"after deleting version 2 the next version must be '3', got {third!r}"
    assert _versions(agent, rid) == ["1", "3"], f"listing after reuse test: {_versions(agent, rid)!r}"

    missing = _code_and_message(
        lambda: agent.get_retrieval_instruction(
            retrievalInstructionId=rid, retrievalInstructionVersion="2"
        )
    )
    code, message = missing
    assert code == "ResourceNotFoundException", f"reading deleted version 2 gave {missing!r}"
    assert message.startswith("Version 2 of retrieval instruction ") and message.endswith(
        " was not found in this account."
    ), f"reading deleted version 2 gave {missing!r}"
    assert _INSTRUCTION_ID.fullmatch(message.split(" ")[5]), (
        f"the not-found message must name the instruction by its id, got {missing!r}"
    )

    agent.delete_retrieval_instruction(retrievalInstructionId=rid, retrievalInstructionVersion="3")
    draft = agent.get_retrieval_instruction(retrievalInstructionId=rid)
    assert draft.get("latestVersion") == "1", (
        f"with only version 1 left, latestVersion must be '1', got {draft.get('latestVersion')!r}"
    )
    assert _versions(agent, rid) == ["1"], f"only version 1 should remain: {_versions(agent, rid)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
