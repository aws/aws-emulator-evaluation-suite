"""cfn-s3-cli-trajectory-derives-the-same-bucket-stacks-as-the-sdk."""

from __future__ import annotations

import json
import subprocess
import time

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "cfn-s3-cli-trajectory-derives-the-same-bucket-stacks-as-the-sdk"
GROUP = "derivation"
SERVICES = ["cloudformation", "s3"]


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The AWS CLI's list-stacks with a two-status filter, then list-stack-resources per stack with
    a JMESPath --query projection to text, derives the same bucket stacks as the boto3 SDK route:
    the CLI is an independent front-end over the same two operations and parses them differently.
    """
    require_tools("aws")
    cfn = ctx.client("cloudformation")
    tok = ctx.unique_name("sim2real-cfns3-cli-")
    stacks = {
        f"{tok}-bucket": _template({"Data": {"Type": "AWS::S3::Bucket"}}),
        f"{tok}-plain": _template({"Handle": {"Type": "AWS::CloudFormation::WaitConditionHandle"}}),
    }
    for name, body in stacks.items():
        _launch(ctx, name, body)
    for name in stacks:
        assert _settle(cfn, name) == "CREATE_COMPLETE", f"stack {name} did not create"

    listed = _aws(ctx, "cloudformation", "list-stacks", "--stack-status-filter", *_ACTIVE,
                  "--query", "StackSummaries[].StackName", "--output", "text").split()
    mine = sorted(n for n in listed if n.startswith(tok))
    assert mine == sorted(stacks), f"the CLI listed {mine!r} under {tok!r}, expected {sorted(stacks)!r}"

    cli_total = []
    for name in mine:
        types = _aws(ctx, "cloudformation", "list-stack-resources", "--stack-name", name,
                     "--query", "StackResourceSummaries[].ResourceType", "--output", "text").split()
        sdk_types = sorted(r["ResourceType"] for r in _resources(cfn, name))
        assert sorted(types) == sdk_types, (
            f"the CLI projected {sorted(types)!r} for {name!r}, the SDK lists {sdk_types!r}"
        )
        if any(t in _VARIANTS for t in types):
            cli_total.append(name)

    sdk = _breakdown(cfn, tok)
    assert cli_total == sdk["total"] == [f"{tok}-bucket"], (
        f"the CLI route counted {cli_total!r} and the SDK route {sdk['total']!r}; both must be "
        f"exactly [{tok}-bucket]"
    )


def _aws(ctx, *argv: str) -> str:
    proc = subprocess.run(["aws", *argv], capture_output=True, text=True, timeout=120,
                          env=ctx.subprocess_env())
    assert proc.returncode == 0, f"aws {' '.join(argv)} exited {proc.returncode}: {proc.stderr!r}"
    return proc.stdout


#: The stack statuses the task counts as ACTIVE — exactly the two its derivation filters on.
_ACTIVE = ("CREATE_COMPLETE", "UPDATE_COMPLETE")

#: The S3 bucket variants the task breaks the answer down by, keyed on CloudFormation resource type.
_VARIANTS = {
    "AWS::S3::Bucket": "regular",
    "AWS::S3Vectors::VectorBucket": "vector",
    "AWS::S3Tables::TableBucket": "table",
}

#: The stack create/delete poll. Over 300, so the suite's re-validation ceiling is lifted to fit a
#: stack round trip that rolls back or tears down a bucket.
_STACK_DEADLINE_S = 600

def _template(resources: dict, outputs: dict | None = None) -> str:
    body: dict = {"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources}
    if outputs:
        body["Outputs"] = outputs
    return json.dumps(body)

def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")

def _stack_status(cfn, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = cfn.describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]

def _settle(cfn, stack: str) -> str:
    """Poll until the stack leaves every *_IN_PROGRESS state and return where it landed."""
    return _poll(lambda: _stack_status(cfn, stack), lambda s: not s.endswith("_IN_PROGRESS"),
                 timeout_s=float(_STACK_DEADLINE_S), interval_s=4.0,
                 description=f"stack {stack} settled")

def _launch(ctx, stack: str, body: str, *, cfn=None, params: dict | None = None) -> str:
    """create_stack asynchronously with its delete registered on the very next statement; returns
    the StackId. The net raises if the delete does not reach GONE."""
    cfn = cfn or ctx.client("cloudformation")

    def _delete_net() -> None:
        cfn.delete_stack(StackName=stack)
        status = _poll(lambda: _stack_status(cfn, stack),
                       lambda s: s in ("GONE", "DELETE_FAILED"),
                       timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
                       description=f"stack {stack} deleted")
        assert status == "GONE", f"stack {stack} delete reached {status}, not GONE"

    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=body,
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in (params or {}).items()],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(_delete_net)
    return stack_id

def _resources(cfn, stack: str) -> list[dict]:
    """Every StackResourceSummary, PAGINATED (a page holds at most 100)."""
    rows: list[dict] = []
    for page in cfn.get_paginator("list_stack_resources").paginate(StackName=stack):
        rows.extend(page["StackResourceSummaries"])
    return rows

def _active_stacks(cfn, prefix: str) -> list[str]:
    """The task's first step, scoped to this check's own stacks: the account is shared, so every
    other stack in it is someone else's estate and not part of the answer."""
    names: list[str] = []
    for page in cfn.get_paginator("list_stacks").paginate(StackStatusFilter=list(_ACTIVE)):
        names.extend(s["StackName"] for s in page["StackSummaries"]
                     if s["StackName"].startswith(prefix))
    return sorted(names)

def _breakdown(cfn, prefix: str) -> dict:
    """The task's derivation: active stacks -> their resource types -> which bucket variants each
    declares. A stack counts ONCE in `total` however many buckets it declares."""
    out: dict = {"total": [], "regular": [], "vector": [], "table": []}
    for name in _active_stacks(cfn, prefix):
        kinds = {_VARIANTS[r["ResourceType"]] for r in _resources(cfn, name)
                 if r["ResourceType"] in _VARIANTS}
        if kinds:
            out["total"].append(name)
            for kind in sorted(kinds):
                out[kind].append(name)
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
