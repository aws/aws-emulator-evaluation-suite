"""cfn-s3-bucket-declared-website-url-is-overridden-by-the-service-value."""

from __future__ import annotations

import json
import time
from urllib.parse import urlparse

from behavioral_harness import tags

CHECK = "cfn-s3-bucket-declared-website-url-is-overridden-by-the-service-value"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_DECLARED = "http://site.example.com/"


def _template(bucket: str, declare_url: bool) -> str:
    props: dict = {
        "BucketName": bucket,
        "WebsiteConfiguration": {"IndexDocument": "front.html", "ErrorDocument": "missing.html"},
    }
    if declare_url:
        props["WebsiteURL"] = _DECLARED
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Web": {"Type": "AWS::S3::Bucket", "Properties": props}},
        "Outputs": {"Address": {"Value": {"Fn::GetAtt": ["Web", "WebsiteURL"]}}},
    })


def _finished(cfn, stack_id: str, budget_s: float = 300.0) -> dict:
    """DescribeStacks once the stack is out of every in-progress status."""
    limit = time.monotonic() + budget_s
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > limit:
            raise AssertionError(f"stack stuck at {stack['StackStatus']!r} after {budget_s}s")
        time.sleep(2)


def _teardown_stack(cfn, stack_id: str):
    def undo() -> None:
        cfn.delete_stack(StackName=stack_id)
        cfn.get_waiter("stack_delete_complete").wait(
            StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 120})

    return undo


def _deploy(ctx, cfn, bucket: str, declare_url: bool) -> str:
    """Deploy one website bucket stack and return its WebsiteURL output."""
    stack_id = cfn.create_stack(StackName=ctx.unique_name("sim2real-xsvc-site-"),
                                TemplateBody=_template(bucket, declare_url), Tags=_LABEL)["StackId"]
    ctx.on_cleanup(_teardown_stack(cfn, stack_id))
    stack = _finished(cfn, stack_id)
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"website stack (declared URL: {declare_url}) ended {stack['StackStatus']!r}")
    outputs = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
    assert "Address" in outputs, f"stack outputs {sorted(outputs)!r} lack the WebsiteURL output"
    return outputs["Address"]


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """WebsiteURL is set by the service, not the template: a bucket declaring its own WebsiteURL
    still deploys, and Fn::GetAtt yields the URL S3 derives for that bucket, in the same form as an
    undeclared twin's, never the declared value.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    plain = ctx.unique_name("sim2real-xsvc-site-p-")
    claimed = ctx.unique_name("sim2real-xsvc-site-c-")

    plain_url = _deploy(ctx, cfn, plain, False)
    claimed_url = _deploy(ctx, cfn, claimed, True)

    assert claimed_url != _DECLARED, "GetAtt WebsiteURL returned the template's declared value"
    parsed = urlparse(claimed_url)
    assert parsed.scheme == "http", f"WebsiteURL scheme is {parsed.scheme!r}, expected 'http'"
    first_label = (parsed.hostname or "").split(".")[0]
    assert first_label == claimed, (
        f"WebsiteURL host starts with {first_label!r}, expected the declaring bucket's name")
    assert claimed_url.replace(claimed, plain, 1) == plain_url, (
        f"declared and undeclared twins resolve different URL forms: {claimed_url!r} vs {plain_url!r}")

    for bucket in (plain, claimed):
        site = s3.get_bucket_website(Bucket=bucket)
        docs = (site["IndexDocument"]["Suffix"], site["ErrorDocument"]["Key"])
        assert docs == ("front.html", "missing.html"), (
            f"S3 website documents read back as {docs!r} for one of the twins")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
