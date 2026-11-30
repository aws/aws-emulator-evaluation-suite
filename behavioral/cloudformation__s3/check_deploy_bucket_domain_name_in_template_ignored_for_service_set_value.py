"""deploy-bucket-domain-name-in-template-ignored-for-service-set-value."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-bucket-domain-name-in-template-ignored-for-service-set-value"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_STILL = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _await_stack(cfn, stack_id: str, budget_s: float = 420.0) -> str:
    """The stack status once no operation is in progress on it."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _STILL:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s}s")
        time.sleep(5)


def _stack_gone(cfn, stack_id: str):
    def undo() -> None:
        cfn.delete_stack(StackName=stack_id)
        status = _await_stack(cfn, stack_id)
        if status != "DELETE_COMPLETE":
            raise AssertionError(f"the stack delete ended {status!r}")

    return undo


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DomainName is read-only on AWS::S3::Bucket: a value written into the template is not used,
    and Fn::GetAtt returns the service-set name of the same form a bucket without it gets."""
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    claimed = ctx.unique_name("sim2real-xsvc-dn-a-")
    plain = ctx.unique_name("sim2real-xsvc-dn-b-")
    supplied = f"{claimed}.example.com"

    body = {
        "Resources": {
            "Claimed": {"Type": "AWS::S3::Bucket", "Properties": {
                "BucketName": claimed, "DomainName": supplied,
                "Tags": [{"Key": "sim2real", "Value": claimed}]}},
            "Plain": {"Type": "AWS::S3::Bucket", "Properties": {
                "BucketName": plain, "Tags": [{"Key": "sim2real", "Value": plain}]}},
        },
        "Outputs": {
            "ClaimedDomain": {"Value": {"Fn::GetAtt": ["Claimed", "DomainName"]}},
            "PlainDomain": {"Value": {"Fn::GetAtt": ["Plain", "DomainName"]}},
        },
    }
    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-dn-"),
        TemplateBody=json.dumps(body),
        Tags=[{"Key": "sim2real", "Value": claimed}],
    )["StackId"]
    ctx.on_cleanup(_stack_gone(cfn, stack_id))
    status = _await_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"a template setting DomainName left the stack {status!r}"

    for name in (claimed, plain):
        s3.head_bucket(Bucket=name)
    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cfn.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])}
    got = outputs.get("ClaimedDomain")
    other = outputs.get("PlainDomain")
    assert got != supplied, f"GetAtt DomainName echoed the template's value {got!r}"
    assert (got or "").split(".")[:2] == [claimed, "s3"], (
        f"GetAtt DomainName was {got!r}; expected its labels to start with the bucket and 's3'"
    )
    assert got.replace(claimed, plain, 1) == other, (
        f"the two buckets' domain names differ in form: {got!r} vs {other!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
