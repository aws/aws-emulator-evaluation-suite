"""unforced-policy-delete-with-version-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unforced-policy-delete-with-version-rejected"
GROUP = "error-semantics"
SERVICES = ["bedrock"]

_DEFINITION = {
    "version": "1",
    "types": [],
    "variables": [
        {
            "name": "isLibraryMember",
            "type": "BOOL",
            "description": "True when the reader holds a current library membership card.",
        },
        {
            "name": "mayBorrowBooks",
            "type": "BOOL",
            "description": "True when the reader is allowed to take books home.",
        },
    ],
    "rules": [{"id": "LOANRULE0001", "expression": "(=> mayBorrowBooks isLibraryMember)"}],
}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An unforced DeleteAutomatedReasoningPolicy on the draft is refused while a numbered version
    exists; deleting the version by its own ARN first lets the same unforced call succeed.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_DeleteAutomatedReasoningPolicy.html
    """
    bedrock = ctx.client("bedrock")
    created = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arp-verblock-"),
        policyDefinition=_DEFINITION,
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    draft_arn = created["policyArn"]
    ctx.on_cleanup(
        _teardown(
            lambda: bedrock.delete_automated_reasoning_policy(policyArn=draft_arn, force=True),
            "ResourceNotFoundException",
        )
    )

    version = bedrock.create_automated_reasoning_policy_version(
        policyArn=draft_arn, lastUpdatedDefinitionHash=created["definitionHash"]
    )
    version_arn = version["policyArn"]
    assert version_arn == f"{draft_arn}:{version['version']}", (
        f"expected the version ARN to be the draft ARN suffixed with :{version['version']}, "
        f"got {version_arn!r}"
    )

    refused = _refusal(lambda: bedrock.delete_automated_reasoning_policy(policyArn=draft_arn))
    want = ("ValidationException", "Cannot delete policy with existing versions.")
    assert refused == want, f"unforced delete with a live version: expected {want!r}, got {refused!r}"

    for arn in (draft_arn, version_arn):
        read = bedrock.get_automated_reasoning_policy(policyArn=arn)
        assert read["policyArn"] == arn, (
            f"expected {arn!r} to survive the refused delete, read back {read['policyArn']!r}"
        )

    bedrock.delete_automated_reasoning_policy(policyArn=version_arn)
    version_gone = _until_refused(
        lambda: bedrock.get_automated_reasoning_policy(policyArn=version_arn),
        "the deleted version to stop reading back",
    )
    want_version_gone = ("ResourceNotFoundException", "Policy version does not exist")
    assert version_gone == want_version_gone, (
        f"expected the deleted version to answer {want_version_gone!r}, got {version_gone!r}"
    )
    draft = bedrock.get_automated_reasoning_policy(policyArn=draft_arn)
    assert draft["version"] == "DRAFT", (
        f"deleting the version must leave the draft in place, read back version {draft['version']!r}"
    )

    bedrock.delete_automated_reasoning_policy(policyArn=draft_arn)
    draft_gone = _refusal(lambda: bedrock.get_automated_reasoning_policy(policyArn=draft_arn))
    want_gone = ("ResourceNotFoundException", "Policy does not exist")
    assert draft_gone == want_gone, (
        f"after the unforced delete succeeded, expected Get to answer {want_gone!r}, got {draft_gone!r}"
    )


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success is an assertion failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded with {answer!r}")


def _until_refused(call, what, budget_s=60.0):
    """Repeat ``call`` until it raises, returning (code, message); still succeeding at the end fails."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            call()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(2)


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
