"""deploy-bucket-regional-domain-name-declared-in-template-is-overridden-by-s3."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-bucket-regional-domain-name-declared-in-template-is-overridden-by-s3"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_SETTLED = ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED")
_CLAIMED_HOST = "site.example.invalid"


def _site_template(bucket: str, claim_host: bool) -> str:
    props: dict = {"BucketName": bucket, "Tags": [{"Key": "sim2real", "Value": "regional-name"}]}
    if claim_host:
        props["RegionalDomainName"] = _CLAIMED_HOST
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {"Site": {"Type": "AWS::S3::Bucket", "Properties": props}},
            "Outputs": {"Regional": {"Value": {"Fn::GetAtt": ["Site", "RegionalDomainName"]}}},
        }
    )


def _finished(cfn, stack_id: str, budget_s: float = 300.0) -> dict:
    """The stack after its create has finished either way, within ``budget_s``."""
    deadline = time.monotonic() + budget_s
    status = None
    while time.monotonic() < deadline:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        status = stack["StackStatus"]
        if status in _SETTLED:
            return stack
        time.sleep(2.0)
    raise AssertionError(f"stack create had not finished after {budget_s}s; last {status!r}")


def _erase(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _regional_host(stack: dict) -> str:
    outs = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
    assert "Regional" in outs, f"stack published no Regional output: {stack.get('Outputs')!r}"
    return outs["Regional"]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """RegionalDomainName of a bucket is S3's to set: a template that declares its own value still
    deploys, and GetAtt answers the host S3 derives from the bucket and region, the same form a
    bucket declaring nothing gets, never the declared value.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    plain_bucket = ctx.unique_name("sim2real-xsvc-rdn-a-").lower()
    plain = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-rdn-a-"),
        TemplateBody=_site_template(plain_bucket, claim_host=False),
        Tags=labels,
    )["StackId"]
    ctx.on_cleanup(lambda sid=plain: _erase(cfn, sid))

    claimed_bucket = ctx.unique_name("sim2real-xsvc-rdn-b-").lower()
    claimed = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-rdn-b-"),
        TemplateBody=_site_template(claimed_bucket, claim_host=True),
        Tags=labels,
    )["StackId"]
    ctx.on_cleanup(lambda sid=claimed: _erase(cfn, sid))

    plain_stack = _finished(cfn, plain)
    assert plain_stack["StackStatus"] == "CREATE_COMPLETE", (
        f"the stack declaring no host ended {plain_stack['StackStatus']!r}"
    )
    claimed_stack = _finished(cfn, claimed)
    assert claimed_stack["StackStatus"] == "CREATE_COMPLETE", (
        f"the stack declaring RegionalDomainName ended {claimed_stack['StackStatus']!r}"
    )

    plain_host = _regional_host(plain_stack)
    claimed_host = _regional_host(claimed_stack)
    assert claimed_host != _CLAIMED_HOST, (
        f"GetAtt RegionalDomainName returned the template's own value {claimed_host!r}"
    )
    parts = claimed_host.split(".")
    assert parts[0] == claimed_bucket and ctx.region in parts, (
        f"GetAtt RegionalDomainName {claimed_host!r} should lead with {claimed_bucket!r} "
        f"and name {ctx.region!r}"
    )
    # Both hosts come from one rule over the bucket name, so swapping the names must match them.
    assert claimed_host.replace(claimed_bucket, plain_bucket, 1) == plain_host, (
        f"declared-value host {claimed_host!r} and plain host {plain_host!r} differ beyond "
        "the bucket name"
    )
    where = s3.get_bucket_location(Bucket=claimed_bucket).get("LocationConstraint")
    assert where == ctx.region, f"the declaring stack's bucket lives in {where!r}, not {ctx.region!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
