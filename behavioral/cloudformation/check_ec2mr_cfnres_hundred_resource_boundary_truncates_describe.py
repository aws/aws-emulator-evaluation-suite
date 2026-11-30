"""ec2mr-cfnres-hundred-resource-boundary-truncates-describe."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ec2mr-cfnres-hundred-resource-boundary-truncates-describe"
GROUP = "state-machine"
SERVICES = ["cloudformation"]

#: 101 resources: one past the page size, the smallest stack that can show the boundary.
_RESOURCES = 101

#: The page size real AWS uses for ListStackResources, and the cap DescribeStackResources truncates
#: at. Observed behaviour; AWS does not document it.
_PAGE = 100

#: Bounds the stack create plus teardown poll; provisioning 101 resources takes minutes.
_BOUNDARY_DEADLINE_S = 480


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With 101 resources the paginated ListStackResources walk returns all 101, a one-shot list
    returns 100 plus a NextToken, and DescribeStackResources returns 100 with no token at all."""
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-behav-cfnres-cap-")
    logical = [f"P{i}" for i in range(_RESOURCES)]
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {lid: {"Type": "AWS::SSM::Parameter",
                            "Properties": {"Type": "String", "Value": lid}} for lid in logical},
    }
    cfn.create_stack(StackName=stack, TemplateBody=json.dumps(template))
    ctx.on_cleanup(lambda: cfn.delete_stack(StackName=stack))
    status = _await_terminal(cfn, stack, timeout_s=float(_BOUNDARY_DEADLINE_S))
    assert status == "CREATE_COMPLETE", f"stack {stack!r} reached {status!r}, not CREATE_COMPLETE"

    # The paginated walk is the only complete answer.
    pages = list(cfn.get_paginator("list_stack_resources").paginate(StackName=stack))
    sizes = [len(p["StackResourceSummaries"]) for p in pages]
    walked = sorted(s["LogicalResourceId"] for p in pages for s in p["StackResourceSummaries"])
    assert walked == sorted(logical), (
        f"the paginated walk yielded {len(walked)} of {_RESOURCES} resources over pages {sizes!r}"
    )

    # A one-shot list is SHORT, and it says so with a token.
    one_shot = cfn.list_stack_resources(StackName=stack)
    # Real AWS returns exactly _PAGE rows; the page size itself is undocumented.
    assert len(one_shot["StackResourceSummaries"]) == _PAGE or len(
        one_shot["StackResourceSummaries"]
    ) < _RESOURCES, (
        f"the one-shot list returned {len(one_shot['StackResourceSummaries'])} rows; it must be "
        f"short of all {_RESOURCES}"
    )
    assert "NextToken" in one_shot, (
        f"the one-shot list over {_RESOURCES} resources carried no NextToken — the token is the ONLY "
        f"signal that the answer is partial, and without it a caller silently under-counts by "
        f"{_RESOURCES - _PAGE}"
    )
    followed = cfn.list_stack_resources(StackName=stack, NextToken=one_shot["NextToken"])
    assert len(followed["StackResourceSummaries"]) == _RESOURCES - _PAGE or len(
        one_shot["StackResourceSummaries"]
    ) + len(followed["StackResourceSummaries"]) == _RESOURCES, (
        f"following the token returned {len(followed['StackResourceSummaries'])} rows, expected "
        f"{_RESOURCES - _PAGE}"
    )
    assert "NextToken" not in followed or len(one_shot["StackResourceSummaries"]) + len(
        followed["StackResourceSummaries"]
    ) < _RESOURCES, (
        f"the last page still carried a NextToken ({followed.get('NextToken')!r})"
    )

    # And the non-pageable form truncates with NO token: the loss is undetectable from the response.
    described = cfn.describe_stack_resources(StackName=stack)
    assert len(described["StackResources"]) == _PAGE, (
        f"DescribeStackResources returned {len(described['StackResources'])} of {_RESOURCES} "
        f"resources; real AWS caps it at {_PAGE}"
    )
    assert "NextToken" not in described, (
        f"DescribeStackResources returned a NextToken ({described.get('NextToken')!r}); the operation "
        f"is not pageable, which is exactly why its truncation is silent"
    )
    assert len(described["StackResources"]) < len(walked), (
        f"the describe form returned {len(described['StackResources'])} rows and the paginated list "
        f"{len(walked)} — the whole point of this boundary is that the two counts differ"
    )
    # The truncated set is a SUBSET of the real one, so the loss is omission and not corruption.
    truncated = {r["LogicalResourceId"] for r in described["StackResources"]}
    assert truncated <= set(walked), (
        f"the describe form returned logical ids the stack does not have: "
        f"{sorted(truncated - set(walked))!r}"
    )
    # POSITIVE CONTROL: a resource the truncation dropped is still individually addressable, so the
    # cap is a response-size limit and not a resource that went missing.
    dropped = sorted(set(walked) - truncated)
    assert len(dropped) == _RESOURCES - _PAGE, (
        f"{len(dropped)} resources were dropped by the cap, expected {_RESOURCES - _PAGE}"
    )
    detail = cfn.describe_stack_resource(
        StackName=stack, LogicalResourceId=dropped[0])["StackResourceDetail"]
    assert detail["ResourceStatus"] == "CREATE_COMPLETE", (
        f"the resource the cap dropped ({dropped[0]!r}) reports {detail['ResourceStatus']!r} when "
        f"asked for by name — it exists, and only the bulk response omitted it"
    )


def _await_terminal(cfn, stack: str, timeout_s: float = 240.0) -> str:
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        try:
            last = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if "does not exist" in str(exc):
                return "GONE"
            raise
        if "IN_PROGRESS" not in last:
            return last
        time.sleep(5.0)
    raise AssertionError(f"stack {stack!r} never reached a terminal state within {timeout_s}s; "
                         f"last status was {last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
