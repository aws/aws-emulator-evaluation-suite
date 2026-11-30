"""delete-retrieval-instruction-with-versions-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-retrieval-instruction-with-versions-rejected"
GROUP = "versioning"
SERVICES = ["bedrock-agent"]

_CONTENT = {"answerPolicy": "Answer only when a retrieved passage supports the answer."}
_INSTRUCTION_ID = re.compile(r"[a-z0-9]{10}")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _missing_ok(fn):
    """Cleanup that treats only ResourceNotFoundException as already deleted."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _await_review(agent, rid: str, budget_s: float = 300.0) -> dict:
    """Poll until the create review has finished; raise unless it passed."""
    deadline = time.monotonic() + budget_s
    while True:
        got = agent.get_retrieval_instruction(retrievalInstructionId=rid)
        if got["lastTransitionStatus"] != "CREATING":
            assert got["lastTransitionStatus"] == "CREATE_SUCCESSFUL", (
                f"create review ended {got['lastTransitionStatus']!r}: "
                f"{got.get('lastTransitionStatusReasons')!r}"
            )
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"create review still running after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deleting a retrieval instruction is refused while any numbered version exists and leaves
    both intact; once the version is deleted the same delete succeeds and the id is dead.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_agent_DeleteRetrievalInstruction.html
    """
    agent = ctx.client("bedrock-agent")
    name = ctx.unique_name("sim2real-ri-del-")

    rid = agent.create_retrieval_instruction(
        name=name, instruction=_CONTENT, tags={"sim2real": CHECK}
    )["retrievalInstructionId"]
    ctx.on_cleanup(_missing_ok(lambda: agent.delete_retrieval_instruction(retrievalInstructionId=rid)))
    assert _INSTRUCTION_ID.fullmatch(rid), (
        f"a retrieval instruction id is 10 lowercase letters or digits, got {len(rid)} characters"
    )
    _await_review(agent, rid)

    agent.create_retrieval_instruction_version(retrievalInstructionId=rid)
    ctx.on_cleanup(
        _missing_ok(
            lambda: agent.delete_retrieval_instruction(
                retrievalInstructionId=rid, retrievalInstructionVersion="1"
            )
        )
    )

    refused = _refusal(lambda: agent.delete_retrieval_instruction(retrievalInstructionId=rid))
    code, message = refused
    assert code == "ConflictException", f"deleting an instruction that has version 1 gave {refused!r}"
    assert message.startswith("Retrieval instruction ") and message.endswith(
        " cannot be deleted while it has versions. Delete its 1 version first by calling "
        "DeleteRetrievalInstruction with the retrievalInstructionVersion parameter, then retry "
        "the delete."
    ), f"deleting an instruction that has version 1 gave {refused!r}"
    assert _INSTRUCTION_ID.fullmatch(message.split(" ")[2]), (
        f"the refusal must name the instruction by its id, got {refused!r}"
    )

    still = agent.get_retrieval_instruction(retrievalInstructionId=rid)
    assert (still["status"], still.get("latestVersion")) == ("ACTIVE", "1"), (
        "the refused delete must leave the instruction ACTIVE with version 1, got "
        f"{(still['status'], still.get('latestVersion'))!r}"
    )
    kept = agent.get_retrieval_instruction(
        retrievalInstructionId=rid, retrievalInstructionVersion="1"
    )
    assert kept["instruction"] == _CONTENT, (
        f"version 1 must survive the refused delete intact, got {kept.get('instruction')!r}"
    )

    dropped = agent.delete_retrieval_instruction(
        retrievalInstructionId=rid, retrievalInstructionVersion="1"
    )
    assert dropped.get("version") == "1", (
        f"a version delete echoes the version removed, got {dropped.get('version')!r}"
    )
    after_version = agent.get_retrieval_instruction(retrievalInstructionId=rid)
    assert "latestVersion" not in after_version, (
        f"with no versions left latestVersion must be absent, got "
        f"{after_version.get('latestVersion')!r}"
    )

    whole = agent.delete_retrieval_instruction(retrievalInstructionId=rid)
    assert "version" not in whole, (
        f"deleting the whole instruction carries no version, got {whole.get('version')!r}"
    )

    read_dead = _refusal(lambda: agent.get_retrieval_instruction(retrievalInstructionId=rid))
    code, message = read_dead
    assert code == "ResourceNotFoundException", f"reading the deleted instruction gave {read_dead!r}"
    assert message.startswith("Retrieval instruction ") and message.endswith(
        " was not found in this account."
    ), f"reading the deleted instruction gave {read_dead!r}"
    assert _INSTRUCTION_ID.fullmatch(message.split(" ")[2]), (
        f"the not-found message must name the instruction by its id, got {read_dead!r}"
    )
    update_dead = _refusal(
        lambda: agent.update_retrieval_instruction(retrievalInstructionId=rid, instruction=_CONTENT)
    )
    code, message = update_dead
    assert code == "ResourceNotFoundException", (
        f"updating the deleted instruction gave {update_dead!r}"
    )
    assert message.startswith("Retrieval instruction ") and message.endswith(
        " was not found in this account."
    ), f"updating the deleted instruction gave {update_dead!r}"
    assert _INSTRUCTION_ID.fullmatch(message.split(" ")[2]), (
        f"the not-found message must name the instruction by its id, got {update_dead!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
