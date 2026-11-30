"""create-retrieval-instruction-duplicate-name-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-retrieval-instruction-duplicate-name-rejected"
GROUP = "naming"
SERVICES = ["bedrock-agent"]

_CONTENT = {"retrievalGuidance": "Look first for passages that mention opening hours."}
_OTHER_CONTENT = {"retrievalGuidance": "Look first for passages that mention parking."}
_INSTRUCTION_ID = re.compile(r"[a-z0-9]{10}")


def _err(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; success raises, quoting the response."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call should have been refused, but returned {out!r}")


def _remove(agent, rid: str):
    """Cleanup deleting one instruction once its review is over; only not-found means gone."""

    def undo() -> None:
        deadline = time.monotonic() + 45.0
        try:
            while True:
                got = agent.get_retrieval_instruction(retrievalInstructionId=rid)
                if got["lastTransitionStatus"] != "CREATING":
                    agent.delete_retrieval_instruction(retrievalInstructionId=rid)
                    return
                if time.monotonic() > deadline:
                    raise AssertionError("review still CREATING after 45s; cannot delete")
                time.sleep(2)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _reviewed(agent, rid: str, budget_s: float = 300.0) -> dict:
    """The instruction as read once its create review is over; raise unless the review passed."""
    deadline = time.monotonic() + budget_s
    while True:
        got = agent.get_retrieval_instruction(retrievalInstructionId=rid)
        if got["lastTransitionStatus"] != "CREATING":
            assert got["lastTransitionStatus"] == "CREATE_SUCCESSFUL", (
                f"the first instruction's review ended {got['lastTransitionStatus']!r}"
            )
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"the first instruction was still CREATING after {budget_s:.0f}s")
        time.sleep(2)


def _ids_named(agent, name: str) -> list[str]:
    ids = []
    for page in agent.get_paginator("list_retrieval_instructions").paginate():
        ids.extend(
            s["retrievalInstructionId"]
            for s in page["retrievalInstructionSummaries"]
            if s.get("name") == name
        )
    return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second retrieval instruction with a name already in use is refused and creates nothing,
    while a different name is accepted at once.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_agent_CreateRetrievalInstruction.html
    """
    agent = ctx.client("bedrock-agent")
    name = ctx.unique_name("sim2real-ri-dup-")

    first = agent.create_retrieval_instruction(
        name=name, instruction=_CONTENT, tags={"sim2real": CHECK}
    )["retrievalInstructionId"]
    ctx.on_cleanup(_remove(agent, first))
    assert _INSTRUCTION_ID.fullmatch(first), (
        f"a retrieval instruction id is 10 lowercase letters or digits, got {len(first)} characters"
    )

    def _second():
        made = agent.create_retrieval_instruction(
            name=name, instruction=_OTHER_CONTENT, tags={"sim2real": CHECK}
        )
        ctx.on_cleanup(_remove(agent, made["retrievalInstructionId"]))
        return made

    refused = _err(_second)
    assert refused == (
        "ConflictException",
        "A retrieval instruction with the requested name already exists in this account. Retry "
        "with a different name, or call ListRetrievalInstructions to find the existing one.",
    ), (
        f"reusing a retrieval instruction name gave {refused!r}"
    )
    owners = _ids_named(agent, name)
    assert owners == [first], (
        f"the refused create must leave one instruction with the name, found {len(owners)}"
    )
    kept = _reviewed(agent, first)
    assert (kept["name"], kept["instruction"]) == (name, _CONTENT), (
        "the refused create must leave the first instruction's content as it was, got "
        f"{kept['instruction']!r}"
    )

    other = name[:-1] + ("x" if name[-1] != "x" else "y")
    neighbour = agent.create_retrieval_instruction(
        name=other, instruction=_CONTENT, tags={"sim2real": CHECK}
    )["retrievalInstructionId"]
    ctx.on_cleanup(_remove(agent, neighbour))
    assert _INSTRUCTION_ID.fullmatch(neighbour), (
        f"a retrieval instruction id is 10 lowercase letters or digits, got {len(neighbour)} characters"
    )
    assert neighbour != first, "a differently named create must get its own identifier"
    seen = agent.get_retrieval_instruction(retrievalInstructionId=neighbour)
    assert seen["name"] == other, f"the neighbour reads back named {seen['name']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
