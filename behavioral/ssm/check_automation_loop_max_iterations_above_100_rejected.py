"""automation-loop-max-iterations-above-100-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-loop-max-iterations-above-100-rejected"
GROUP = "automation"
SERVICES = ["ssm"]


def _runbook(max_iterations: int) -> str:
    """A do-while loop that would stop after one pass, capped at max_iterations."""
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "sim2real loop bound runbook",
        "mainSteps": [{
            "name": "repeat",
            "action": "aws:loop",
            "isEnd": True,
            "inputs": {
                "MaxIterations": max_iterations,
                "LoopCondition": {"Variable": "{{repeat.CurrentIteration}}",
                                  "NumericLesser": 1},
                "Steps": [{"name": "nap", "action": "aws:sleep",
                           "inputs": {"Duration": "PT1S"}}],
            },
        }],
    })


def _gone_ok(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the error fn raises; a success raises naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {got!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An aws:loop MaxIterations of 100, the documented maximum, is accepted; 101 is refused at
    CreateDocument with InvalidDocumentContent and no document is created.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-action-loop.html
    """
    ssm = ctx.client("ssm")
    tag = [{"Key": "sim2real", "Value": "loop-bound"}]

    at_limit = ctx.unique_name("sim2real-loopcap-ok-")
    ssm.create_document(Name=at_limit, DocumentType="Automation", DocumentFormat="JSON",
                        Content=_runbook(100), Tags=tag)
    ctx.on_cleanup(_gone_ok(lambda: ssm.delete_document(Name=at_limit), "InvalidDocument"))
    deadline = time.monotonic() + 60
    while (status := ssm.describe_document(Name=at_limit)["Document"]["Status"]) != "Active":
        assert time.monotonic() < deadline, f"MaxIterations 100 runbook stuck at {status!r}"
        time.sleep(2)

    over = ctx.unique_name("sim2real-loopcap-over-")
    ctx.on_cleanup(_gone_ok(lambda: ssm.delete_document(Name=over), "InvalidDocument"))
    got = _refusal(lambda: ssm.create_document(
        Name=over, DocumentType="Automation", DocumentFormat="JSON",
        Content=_runbook(101), Tags=tag))
    expected = ("InvalidDocumentContent",
                "In step repeat, the 'MaxIterations' input must be at least 1 and not greater "
                "than 100. Provided value was 101.")
    assert got == expected, (
        f"MaxIterations 101 must be refused as invalid content; got {got!r}"
    )

    absent_code, absent_message = _refusal(lambda: ssm.describe_document(Name=over))
    assert absent_code == "InvalidDocument" and over in absent_message, (
        f"the refused runbook must not exist; describing it gave "
        f"{(absent_code, absent_message)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
