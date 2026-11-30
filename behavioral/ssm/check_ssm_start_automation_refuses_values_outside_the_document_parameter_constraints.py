"""ssm-start-automation-refuses-values-outside-the-document-parameter-constraints."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ssm-start-automation-refuses-values-outside-the-document-parameter-constraints"
GROUP = "automation"
SERVICES = ['ssm']

_DONE = ("Success", "Failed", "TimedOut", "Cancelled")


def _automation_document(ctx, ssm, steps, parameters=None):
    """Create an Automation document from ``steps`` and register its deletion."""
    name = ctx.unique_name("sim2real-behav-auto-")
    content = {"schemaVersion": "0.3", "mainSteps": steps}
    if parameters:
        content["parameters"] = parameters
    ssm.create_document(Name=name, DocumentType="Automation", Content=json.dumps(content))
    ctx.on_cleanup(lambda: ssm.delete_document(Name=name))
    return name


def _finished(ssm, execution_id, timeout_s=120):
    deadline = time.monotonic() + timeout_s
    while True:
        ex = ssm.get_automation_execution(AutomationExecutionId=execution_id)["AutomationExecution"]
        if ex["AutomationExecutionStatus"] in _DONE:
            return ex
        if time.monotonic() >= deadline:
            raise AssertionError(f"automation {execution_id} still {ex['AutomationExecutionStatus']!r}")
        time.sleep(2)


def _expect_error(fn, code, message):
    """Assert ``fn()`` raises exactly ``(code, message)``; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    raise AssertionError(f"expected {(code, message)!r}, but the call succeeded: {result!r}")


_BAD_ENUM = ("InvalidAutomationExecutionParametersException",
             'Parameter "env" has value "qa" not found in [dev, prod].')
_BAD_INTEGER = ("InvalidAutomationExecutionParametersException",
                "Parameter type error. The value supplied for count is not a valid Integer.")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartAutomationExecution refuses a value outside a parameter's allowedValues and a
    non-numeric Integer with InvalidAutomationExecutionParametersException; valid values start.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_StartAutomationExecution.html
    """
    ssm = ctx.client("ssm")
    doc = _automation_document(
        ctx, ssm, [{"name": "pause", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}}],
        parameters={"env": {"type": "String", "allowedValues": ["dev", "prod"], "default": "dev"},
                    "count": {"type": "Integer", "default": 1}})
    ex = _finished(ssm, ssm.start_automation_execution(
        DocumentName=doc, Parameters={"env": ["prod"], "count": ["2"]})["AutomationExecutionId"])
    assert ex["AutomationExecutionStatus"] == "Success", f"the valid control ended {ex!r}"
    _expect_error(lambda: ssm.start_automation_execution(DocumentName=doc, Parameters={"env": ["qa"]}), *_BAD_ENUM)
    _expect_error(lambda: ssm.start_automation_execution(DocumentName=doc, Parameters={"count": ["abc"]}),
                  *_BAD_INTEGER)
    executions = ssm.describe_automation_executions(
        Filters=[{"Key": "DocumentNamePrefix", "Values": [doc]}])["AutomationExecutionMetadataList"]
    assert len(executions) == 1, (
        f"two rejected starts must create no execution; {doc} shows {len(executions)}, expected 1"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
