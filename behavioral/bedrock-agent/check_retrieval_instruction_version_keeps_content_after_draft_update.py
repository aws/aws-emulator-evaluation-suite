"""retrieval-instruction-version-keeps-content-after-draft-update."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retrieval-instruction-version-keeps-content-after-draft-update"
GROUP = "versioning"
SERVICES = ["bedrock-agent"]

_FIRST = {
    "persona": "A courteous assistant for a garden supply shop.",
    "answerFormat": "Answer in at most three short sentences.",
}
# Update is a full replacement of the four fields, so persona and answerFormat must vanish.
_SECOND = {"retrievalGuidance": "Prefer passages about watering schedules and soil types."}
_INSTRUCTION_ID = re.compile(r"[a-z0-9]{10}")


def _gone_ok(fn):
    """Cleanup that treats only ResourceNotFoundException as already deleted."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _settle(agent, rid: str, want: str, budget_s: float = 300.0) -> dict:
    """Poll the DRAFT read until the last create or update finishes; raise unless it is ``want``."""
    deadline = time.monotonic() + budget_s
    while True:
        got = agent.get_retrieval_instruction(retrievalInstructionId=rid)
        state = got["lastTransitionStatus"]
        if state not in ("CREATING", "UPDATING"):
            assert state == want, (
                f"review ended in {state!r}, expected {want!r}; "
                f"reasons={got.get('lastTransitionStatusReasons')!r}"
            )
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"still {state!r} after {budget_s:.0f}s of polling")
        time.sleep(2)


def _delete_when_settled(agent, rid: str) -> None:
    """The instruction itself may be deleted only once no create or update is running."""
    deadline = time.monotonic() + 45.0
    while True:
        state = agent.get_retrieval_instruction(retrievalInstructionId=rid)["lastTransitionStatus"]
        if state not in ("CREATING", "UPDATING"):
            agent.delete_retrieval_instruction(retrievalInstructionId=rid)
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instruction still {state!r} after 45s; cannot delete it")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A numbered version freezes the reviewed content: after the draft is replaced, DRAFT serves
    the new fields only while version 1 still serves the original fields unchanged.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_agent_GetRetrievalInstruction.html
    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_agent_UpdateRetrievalInstruction.html
    """
    agent = ctx.client("bedrock-agent")
    name = ctx.unique_name("sim2real-ri-snap-").replace("-", "_")[:100]

    created = agent.create_retrieval_instruction(
        name=name,
        instruction=_FIRST,
        description="garden shop answers",
        tags={"sim2real": CHECK},
    )
    rid = created["retrievalInstructionId"]
    ctx.on_cleanup(_gone_ok(lambda: _delete_when_settled(agent, rid)))
    assert _INSTRUCTION_ID.fullmatch(rid), (
        f"a retrieval instruction id is 10 lowercase letters or digits, got {len(rid)} characters"
    )

    first = _settle(agent, rid, "CREATE_SUCCESSFUL")
    assert first["status"] == "ACTIVE", f"a passed review must activate, got {first['status']!r}"
    assert first["instruction"] == _FIRST, f"DRAFT after create served {first['instruction']!r}"
    assert "latestVersion" not in first, (
        f"no version exists yet, but latestVersion={first.get('latestVersion')!r}"
    )

    v1 = agent.create_retrieval_instruction_version(
        retrievalInstructionId=rid, description="first cut"
    )
    ctx.on_cleanup(
        _gone_ok(
            lambda: agent.delete_retrieval_instruction(
                retrievalInstructionId=rid, retrievalInstructionVersion="1"
            )
        )
    )
    assert v1["version"] == "1", f"the first version must be numbered '1', got {v1['version']!r}"

    agent.update_retrieval_instruction(
        retrievalInstructionId=rid, instruction=_SECOND, description="watering focus"
    )
    draft = _settle(agent, rid, "UPDATE_SUCCESSFUL")
    assert draft["instruction"] == _SECOND, (
        f"an update replaces all four fields, so DRAFT must be {_SECOND!r}, "
        f"got {draft['instruction']!r}"
    )
    assert draft["version"] == "DRAFT", f"a versionless read described {draft['version']!r}"
    assert draft["latestVersion"] == "1", (
        f"DRAFT must name the newest existing version '1', got {draft.get('latestVersion')!r}"
    )
    assert draft["description"] == "watering focus", (
        f"the update's description applies with its content, got {draft.get('description')!r}"
    )

    frozen = agent.get_retrieval_instruction(
        retrievalInstructionId=rid, retrievalInstructionVersion="1"
    )
    assert frozen["instruction"] == _FIRST, (
        f"version 1 must keep the content it was cut from, got {frozen['instruction']!r}"
    )
    assert (frozen["version"], frozen["status"], frozen["lastTransitionStatus"]) == (
        "1",
        "ACTIVE",
        "CREATE_SUCCESSFUL",
    ), (
        "a numbered version is always ACTIVE and CREATE_SUCCESSFUL, got "
        f"{(frozen['version'], frozen['status'], frozen['lastTransitionStatus'])!r}"
    )
    assert frozen.get("description") == "first cut", (
        f"a version carries its own description, got {frozen.get('description')!r}"
    )
    assert "latestVersion" not in frozen, (
        f"latestVersion appears only on a DRAFT read, got {frozen.get('latestVersion')!r}"
    )

    listed = []
    for page in agent.get_paginator("list_retrieval_instruction_versions").paginate(
        retrievalInstructionId=rid
    ):
        listed.extend(s["version"] for s in page["retrievalInstructionVersionSummaries"])
    assert listed == ["1"], f"exactly version '1' was created, listing gave {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
