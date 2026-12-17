"""reasoning-policy-definition-hash-follows-definition-content."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reasoning-policy-definition-hash-follows-definition-content"
GROUP = "concurrency-token"
SERVICES = ["bedrock"]


def _definition(limit: int) -> dict:
    """A luggage rule whose weight limit is ``limit`` kilograms."""
    return {
        "version": "1.0",
        "types": [],
        "variables": [
            {"name": "bagWeight", "type": "INT", "description": "The checked bag's weight in kilograms."},
            {"name": "feeDue", "type": "BOOL", "description": "An overweight fee is due."},
        ],
        "rules": [{"id": "BAGS00000001", "expression": f"(=> (> bagWeight {limit}) feeDue)"}],
    }


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A policy's definitionHash is a function of its definition: two policies with one definition
    share it, another definition differs, and updating back to the first definition restores it.
    """
    br = ctx.client("bedrock")
    marker = [{"key": "sim2real", "value": CHECK}]

    def create(limit: int) -> dict:
        made = br.create_automated_reasoning_policy(
            name=ctx.unique_name("sim2real-arhash-"), policyDefinition=_definition(limit), tags=marker
        )
        ctx.on_cleanup(_teardown(
            lambda a=made["policyArn"]: br.delete_automated_reasoning_policy(policyArn=a, force=True),
            "ResourceNotFoundException",
        ))
        return made

    first, twin, other = create(23), create(23), create(32)
    assert first["policyArn"] != twin["policyArn"], "two creates answered one policy ARN"
    assert twin["definitionHash"] == first["definitionHash"], (
        "two policies created with one definition answered different definition hashes"
    )
    assert other["definitionHash"] != first["definitionHash"], (
        "a definition with another weight limit answered the same definition hash"
    )

    moved = br.update_automated_reasoning_policy(policyArn=first["policyArn"], policyDefinition=_definition(32))
    assert moved["definitionHash"] == other["definitionHash"], (
        "updating to the other definition answered a hash unlike the policy created with it"
    )
    read = br.get_automated_reasoning_policy(policyArn=first["policyArn"])
    assert read["definitionHash"] == other["definitionHash"], "the updated policy reads another definition hash"

    back = br.update_automated_reasoning_policy(policyArn=first["policyArn"], policyDefinition=_definition(23))
    assert back["definitionHash"] == first["definitionHash"], (
        "updating back to the first definition did not restore its definition hash"
    )
    final = br.get_automated_reasoning_policy(policyArn=first["policyArn"])
    assert final["definitionHash"] == twin["definitionHash"], (
        "the restored policy reads a hash unlike its twin's"
    )
    untouched = br.get_automated_reasoning_policy(policyArn=twin["policyArn"])
    assert untouched["definitionHash"] == twin["definitionHash"], "updating one policy moved its twin's hash"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
