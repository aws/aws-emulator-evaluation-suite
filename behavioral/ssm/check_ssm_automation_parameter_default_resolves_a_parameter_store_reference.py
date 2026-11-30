"""ssm-automation-parameter-default-resolves-a-parameter-store-reference."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ssm-automation-parameter-default-resolves-a-parameter-store-reference"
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


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A runbook parameter whose default is {{ssm:<name>}} takes that parameter's value, so the
    step that writes it into a second parameter stores the source value, not the reference.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-tutorial-update-patch-golden-ami.html
    """
    ssm = ctx.client("ssm")
    src = "/" + ctx.unique_name("sim2real-behav-autoref-src-")
    dst = "/" + ctx.unique_name("sim2real-behav-autoref-dst-")
    value = ctx.unique_name("resolved-")
    ssm.put_parameter(Name=src, Value=value, Type="String")
    ctx.on_cleanup(lambda: ssm.delete_parameter(Name=src))
    # The automation creates dst; removed here whether or not it ran.
    ctx.on_cleanup(lambda: ssm.delete_parameters(Names=[dst]))
    doc = _automation_document(
        ctx, ssm,
        [{"name": "copy", "action": "aws:executeAwsApi",
          "inputs": {"Service": "ssm", "Api": "PutParameter", "Name": dst, "Type": "String",
                     "Value": "{{ SourceValue }}"}}],
        parameters={"SourceValue": {"type": "String", "default": "{{ssm:%s}}" % src}})
    ex = _finished(ssm, ssm.start_automation_execution(DocumentName=doc)["AutomationExecutionId"])
    assert ex["AutomationExecutionStatus"] == "Success", (
        f"the automation ended {ex['AutomationExecutionStatus']!r}: {ex.get('FailureMessage')!r}"
    )
    got = ssm.get_parameter(Name=dst)["Parameter"]["Value"]
    assert got == value, f"{dst} holds {got!r}, expected the resolved value {value!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
