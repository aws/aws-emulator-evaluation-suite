"""deploy-untag-cloudformation-system-tag-from-client-certificate-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-untag-cloudformation-system-tag-from-client-certificate-rejected"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation"]

_CERT = "BackendMtlsCert"
_SYSTEM_KEY = "aws:cloudformation:stack-name"

_TEMPLATE = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {
        _CERT: {
            "Type": "AWS::ApiGateway::ClientCertificate",
            "Properties": {"Description": "sim2real certificate whose system tags stay put"},
        },
    },
})


def _wait_stack(cfn, stack_id: str, budget_s: float) -> str:
    """Poll the stack every 2 s until its status leaves *_IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack status {status!r} did not settle in {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    final = _wait_stack(cfn, stack_id, 240)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack teardown ended {final!r}")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) ``fn`` is refused with; it raises when ``fn`` succeeds."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """API Gateway refuses UntagResource of an aws:cloudformation:* key on a stack's certificate,
    the system tag stays, and a customer key on the same certificate untags normally.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-resource-tags.html
    """
    cfn = ctx.client("cloudformation")
    agw = ctx.client("apigateway")
    stack_name = ctx.unique_name("sim2real-xsvc-untag-")

    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_TEMPLATE,
        Tags=[{"Key": "sim2real", "Value": stack_name}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cfn, sid))
    left = ctx.time_left()
    status = _wait_stack(cfn, stack_id, 300 if left is None else max(10.0, min(300, left - 60)))
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"

    cert_id = cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId=_CERT
    )["StackResourceDetail"]["PhysicalResourceId"]
    arn = f"arn:aws:apigateway:{ctx.region}::/clientcertificates/{cert_id}"
    before = agw.get_tags(resourceArn=arn).get("tags", {})
    assert before.get(_SYSTEM_KEY) == stack_name, (
        f"the certificate's {_SYSTEM_KEY} tag is {before.get(_SYSTEM_KEY)!r}, expected the stack name"
    )

    # Positive control: a customer key on the same certificate tags and untags.
    agw.tag_resource(resourceArn=arn, tags={"owner": "platform"})
    agw.untag_resource(resourceArn=arn, tagKeys=["owner"])
    control = agw.get_tags(resourceArn=arn).get("tags", {})
    assert "owner" not in control, f"UntagResource left the customer key: {sorted(control)!r}"

    got = _refusal(lambda: agw.untag_resource(resourceArn=arn, tagKeys=[_SYSTEM_KEY]))
    assert got == (
        "BadRequestException",
        "Invalid tag key. Tag keys cannot start with 'aws:' (case insensitive)",
    ), (
        f"untagging {_SYSTEM_KEY} gave {got!r}"
    )

    after = agw.get_tags(resourceArn=arn).get("tags", {})
    assert after.get(_SYSTEM_KEY) == stack_name, (
        f"after the refused untag the certificate's {_SYSTEM_KEY} tag is "
        f"{after.get(_SYSTEM_KEY)!r}, expected the stack name"
    )
    assert after == control, (
        f"after the refused untag the tag keys are {sorted(after)!r}, expected {sorted(control)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
