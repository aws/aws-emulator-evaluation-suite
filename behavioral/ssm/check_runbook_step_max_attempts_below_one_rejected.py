"""runbook-step-max-attempts-below-one-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "runbook-step-max-attempts-below-one-rejected"
GROUP = "automation"
SERVICES = ["ssm"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _runbook(attempts: int) -> str:
    return json.dumps({
        "schemaVersion": "0.3",
        "mainSteps": [{"name": "hold", "action": "aws:sleep", "maxAttempts": attempts,
                       "inputs": {"Duration": "PT1S"}}],
    })


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDocument refuses an Automation step whose maxAttempts is 0 and stores nothing under
    that name, while the same runbook with maxAttempts 1 is created and read back.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-actions.html
    """
    ssm = ctx.client("ssm")
    tags_ = [{"Key": "sim2real", "Value": CHECK}]

    accepted = ctx.unique_name("sim2real-attempts-one-")
    ssm.create_document(Name=accepted, Content=_runbook(1), DocumentType="Automation",
                        DocumentFormat="JSON", Tags=tags_)
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=accepted), "InvalidDocument"))
    stored = json.loads(ssm.get_document(Name=accepted)["Content"])
    assert stored["mainSteps"][0]["maxAttempts"] == 1, (
        f"the accepted runbook reads back step {stored['mainSteps'][0]!r}"
    )

    rejected = ctx.unique_name("sim2real-attempts-zero-")
    # Registered first: a target that accepts the runbook still has it deleted.
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=rejected), "InvalidDocument"))
    code, message = _refused(lambda: ssm.create_document(
        Name=rejected, Content=_runbook(0), DocumentType="Automation", DocumentFormat="JSON",
        Tags=tags_))
    # The parser appends the position of the step it rejects; the statement precedes it.
    stated = message.split(" at Line: ", 1)[0]
    assert (code, stated) == (
        "InvalidDocumentContent",
        '"maxAttempts" is not a positive integer in step detail.',
    ), f"maxAttempts 0 answered {(code, message)!r}"

    code, message = _refused(lambda: ssm.describe_document(Name=rejected))
    assert code == "InvalidDocument" and message.startswith("Document with name ") and (
        message.endswith(" does not exist.")
    ), f"reading the refused runbook's name answered {(code, message)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
