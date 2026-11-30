"""ec2mr-cfnres-same-stack-name-two-regions-resolve-independently."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ec2mr-cfnres-same-stack-name-two-regions-resolve-independently"
GROUP = "state-machine"
SERVICES = ["cloudformation"]

#: Candidate regions in preference order: ctx.region is one endpoint and the first of these that
#: differs is the other, so no region pair is hardcoded.
_REGION_POOL = ("us-west-1", "us-west-2", "us-east-1")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The same stack name deployed in two regions yields two stacks with different StackIds and
    physical resources, and each regional endpoint reports only its own stack."""
    other = next(r for r in _REGION_POOL if r != ctx.region)
    here = ctx.client("cloudformation")
    there = ctx.client("cloudformation", region=other)
    assert other != ctx.region, f"the two endpoints must differ; both resolved to {other!r}"

    name = ctx.unique_name("sim2real-behav-cfnres-mr-")
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Param": {"Type": "AWS::SSM::Parameter",
                                "Properties": {"Type": "String", "Value": "multiregion"}}},
    }
    ids = {}
    for region, client in ((ctx.region, here), (other, there)):
        created = client.create_stack(StackName=name, TemplateBody=json.dumps(template))
        ctx.on_cleanup(lambda c=client: c.delete_stack(StackName=name))
        ids[region] = created["StackId"]
    for region, client in ((ctx.region, here), (other, there)):
        status = _await_terminal(client, name)
        assert status == "CREATE_COMPLETE", (
            f"the {region} copy of {name!r} reached {status!r}, not CREATE_COMPLETE"
        )

    assert ids[ctx.region] != ids[other], (
        f"both regions minted the same StackId {ids[ctx.region]!r} for {name!r} — a stack id is "
        f"region-qualified and two stacks cannot share one"
    )
    for region, stack_id in ids.items():
        assert stack_id.split(":")[3] == region, (
            f"the {region} stack's id {stack_id!r} names region {stack_id.split(':')[3]!r}"
        )

    physical = {}
    for region, client in ((ctx.region, here), (other, there)):
        rows = _summaries(client, name)
        assert [r["LogicalResourceId"] for r in rows] == ["Param"], (
            f"the {region} copy lists {[r['LogicalResourceId'] for r in rows]!r}, expected exactly "
            f"['Param'] — anything more means the two regions' resources were merged"
        )
        physical[region] = rows[0]["PhysicalResourceId"]
        described = client.describe_stack_resources(StackName=name)["StackResources"]
        assert {r["StackId"] for r in described} == {ids[region]}, (
            f"the {region} endpoint attributed {name!r}'s resources to "
            f"{sorted({r['StackId'] for r in described})!r}, not to its own stack {ids[region]!r}"
        )

    assert physical[ctx.region] != physical[other], (
        f"both regions report the same PhysicalResourceId {physical[ctx.region]!r}; each stack "
        f"created its own SSM parameter, and an SSM name is itself region-scoped"
    )
    # The other region's stack must be invisible BY ITS OWN ARN from here, which is the strongest
    # form: even a fully region-qualified handle does not cross the endpoint.
    code, message = _error(lambda: here.describe_stack_resources(StackName=ids[other]))
    assert code == "ValidationError", (
        f"the {ctx.region} endpoint answered {code!r} for {other}'s stack ARN {ids[other]!r}; real "
        f"AWS rejects it with ValidationError"
    )
    assert message == f"Stack with id {ids[other]} does not exist", (
        f"the {ctx.region} endpoint's refusal of {other}'s stack ARN said {message!r}"
    )


def _summaries(client, stack: str) -> list[dict]:
    out: list[dict] = []
    for page in client.get_paginator("list_stack_resources").paginate(StackName=stack):
        out.extend(page["StackResourceSummaries"])
    return out


def _error(fn) -> tuple[str, str]:
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call SUCCEEDED and returned {result!r}; real AWS rejects it")


def _await_terminal(client, stack: str, timeout_s: float = 240.0) -> str:
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        try:
            last = client.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if "does not exist" in str(exc):
                return "GONE"
            raise
        if "IN_PROGRESS" not in last:
            return last
        time.sleep(3.0)
    raise AssertionError(f"stack {stack!r} never reached a terminal state within {timeout_s}s; "
                         f"last status was {last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
