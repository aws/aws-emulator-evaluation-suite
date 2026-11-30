"""deploy-bucket-dualstack-domain-name-declared-in-template-is-overridden-by-s3."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-bucket-dualstack-domain-name-declared-in-template-is-overridden-by-s3"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_DONE = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED"}
_TEMPLATE_HOST = "dual.example.invalid"


def _dual_template(bucket: str, with_value: bool) -> str:
    bucket_props: dict = {
        "BucketName": bucket,
        "Tags": [{"Key": "sim2real", "Value": "dualstack-name"}],
    }
    if with_value:
        bucket_props["DualStackDomainName"] = _TEMPLATE_HOST
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {"Dual": {"Type": "AWS::S3::Bucket", "Properties": bucket_props}},
            "Outputs": {"DualHost": {"Value": {"Fn::GetAtt": ["Dual", "DualStackDomainName"]}}},
        }
    )


def _await_create(cfn, stack_id: str, limit_s: float = 300.0) -> dict:
    """Read the stack until its create reaches an end state, for up to ``limit_s``."""
    stop = time.monotonic() + limit_s
    last = None
    while time.monotonic() < stop:
        last = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if last["StackStatus"] in _DONE:
            return last
        time.sleep(2.0)
    raise AssertionError(f"create of the stack did not end in {limit_s}s; last {last and last['StackStatus']!r}")


def _tear_down(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _dual_host(stack: dict) -> str:
    published = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
    assert "DualHost" in published, f"no DualHost output on the stack: {stack.get('Outputs')!r}"
    return published["DualHost"]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DualStackDomainName of a bucket comes from S3: a template supplying its own value deploys,
    yet GetAtt yields the dual-stack host derived from the bucket and region, matching a bucket
    that supplied none.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    stack_tags = [{"Key": "sim2real", "Value": CHECK}]

    bare_bucket = ctx.unique_name("sim2real-xsvc-dsn-a-").lower()
    bare = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-dsn-a-"),
        TemplateBody=_dual_template(bare_bucket, with_value=False),
        Tags=stack_tags,
    )["StackId"]
    ctx.on_cleanup(lambda sid=bare: _tear_down(cfn, sid))

    valued_bucket = ctx.unique_name("sim2real-xsvc-dsn-b-").lower()
    valued = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-dsn-b-"),
        TemplateBody=_dual_template(valued_bucket, with_value=True),
        Tags=stack_tags,
    )["StackId"]
    ctx.on_cleanup(lambda sid=valued: _tear_down(cfn, sid))

    bare_stack = _await_create(cfn, bare)
    valued_stack = _await_create(cfn, valued)
    ends = (bare_stack["StackStatus"], valued_stack["StackStatus"])
    assert ends == ("CREATE_COMPLETE", "CREATE_COMPLETE"), (
        f"(no value, template value) stacks ended {ends!r}"
    )

    host = _dual_host(valued_stack)
    assert host != _TEMPLATE_HOST, f"GetAtt DualStackDomainName echoed the template value {host!r}"
    labels = host.split(".")
    assert labels[0] == valued_bucket and "dualstack" in labels and ctx.region in labels, (
        f"GetAtt DualStackDomainName {host!r} should lead with {valued_bucket!r} and carry the "
        f"dualstack and {ctx.region!r} labels"
    )
    reference = _dual_host(bare_stack)
    assert host.replace(valued_bucket, bare_bucket, 1) == reference, (
        f"host {host!r} and the no-value bucket's {reference!r} differ beyond the bucket name"
    )
    head = s3.head_bucket(Bucket=valued_bucket)
    region = head["ResponseMetadata"]["HTTPHeaders"].get("x-amz-bucket-region")
    assert region == ctx.region, f"HeadBucket placed the bucket in {region!r}, not {ctx.region!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
