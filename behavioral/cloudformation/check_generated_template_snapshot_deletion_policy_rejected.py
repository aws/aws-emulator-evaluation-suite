"""generated-template-snapshot-deletion-policy-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "generated-template-snapshot-deletion-policy-rejected"
GROUP = "iac-generator"
SERVICES = ["cloudformation"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {sorted(result)!r}")


def _settled_status(cfn, name: str, ctx) -> str:
    """The generated template's status once it is COMPLETE or FAILED."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(180.0, left - 90.0))
    while True:
        status = cfn.describe_generated_template(GeneratedTemplateName=name)["Status"]
        if status in ("COMPLETE", "FAILED"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"generated template still {status!r} at the deadline")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "resource:account-singleton:cfn-generated-template")
def run(ctx) -> None:
    """A generated template's DeletionPolicy takes only DELETE or RETAIN: SNAPSHOT is refused with a
    ValidationError and leaves no template, while the same request with RETAIN is accepted.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_TemplateConfiguration.html
    """
    cfn = ctx.client("cloudformation")
    name = ctx.unique_name("sim2real-gtsnap-")

    # Registered first so an unexpected acceptance is still deleted.
    ctx.on_cleanup(_teardown(lambda n=name: cfn.delete_generated_template(GeneratedTemplateName=n),
                             "GeneratedTemplateNotFound"))
    refused = _refusal(lambda: cfn.create_generated_template(
        GeneratedTemplateName=name,
        TemplateConfiguration={"DeletionPolicy": "SNAPSHOT", "UpdateReplacePolicy": "RETAIN"},
    ))
    expected = (
        "ValidationError",
        "1 validation error detected: Value 'SNAPSHOT' at 'templateConfiguration.deletionPolicy' "
        "failed to satisfy constraint: Member must satisfy enum value set: [RETAIN, DELETE]",
    )
    assert refused == expected, f"SNAPSHOT DeletionPolicy answered {refused!r}"

    absent = _refusal(lambda: cfn.describe_generated_template(GeneratedTemplateName=name))
    # The message ends with a request id no call returns, so it is matched around that id.
    code, message = absent
    assert code == "GeneratedTemplateNotFound" and message.startswith(
        f"Template with arn {name} does not exist (Service: "
    ) and message.endswith("; Proxy: null)"), f"the refused name reads {absent!r}"

    accepted = cfn.create_generated_template(
        GeneratedTemplateName=name,
        TemplateConfiguration={"DeletionPolicy": "RETAIN", "UpdateReplacePolicy": "RETAIN"},
    )
    shape = rf"arn:aws[a-z-]*:cloudformation:{re.escape(ctx.region)}:{ctx.account}:generatedTemplate/[0-9a-f-]{{36}}"
    assert re.fullmatch(shape, accepted["GeneratedTemplateId"]), (
        "the RETAIN neighbour returned an id that is not a generatedTemplate ARN"
    )
    assert _settled_status(cfn, name, ctx) == "COMPLETE", "the RETAIN neighbour did not complete"
    config = cfn.describe_generated_template(GeneratedTemplateName=name).get("TemplateConfiguration")
    assert config == {"DeletionPolicy": "RETAIN", "UpdateReplacePolicy": "RETAIN"}, (
        f"the accepted template holds TemplateConfiguration {config!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
