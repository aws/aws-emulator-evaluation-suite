"""ec2mr-cfnres-cli-and-sdk-agree-on-resource-projection."""
from __future__ import annotations

import json
import subprocess
import time

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "ec2mr-cfnres-cli-and-sdk-agree-on-resource-projection"
GROUP = "state-machine"
SERVICES = ["cloudformation"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """`aws cloudformation list-stack-resources` returns the same resources as the SDK, in JSON and
    under a client-side `--query` with `--output text` (one four-field row per resource)."""
    require_tools("aws")
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-behav-cfnres-cli-")
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Param": {"Type": "AWS::SSM::Parameter",
                      "Properties": {"Type": "String", "Value": "cli"}},
            "Queue": {"Type": "AWS::SQS::Queue", "Properties": {}},
            "Topic": {"Type": "AWS::SNS::Topic", "Properties": {}},
        },
    }
    cfn.create_stack(StackName=stack, TemplateBody=json.dumps(template))
    ctx.on_cleanup(lambda: cfn.delete_stack(StackName=stack))
    status = _await_terminal(cfn, stack)
    assert status == "CREATE_COMPLETE", f"stack {stack!r} reached {status!r}, not CREATE_COMPLETE"

    sdk = {s["LogicalResourceId"]: (s["ResourceType"], s["PhysicalResourceId"])
           for s in _summaries(cfn, stack)}

    raw = _aws(ctx, ["cloudformation", "list-stack-resources", "--stack-name", stack,
                     "--output", "json"])
    cli = {s["LogicalResourceId"]: (s["ResourceType"], s["PhysicalResourceId"])
           for s in json.loads(raw)["StackResourceSummaries"]}
    assert cli == sdk, f"the CLI projected {cli!r} and the SDK {sdk!r} over the same stack"

    # --query is applied client-side by the CLI, then rendered as tab-separated text.
    text = _aws(ctx, [
        "cloudformation", "list-stack-resources", "--stack-name", stack, "--query",
        "StackResourceSummaries[].[ResourceType,LogicalResourceId,PhysicalResourceId,"
        "ResourceStatus]", "--output", "text"])
    rows = [line.split("\t") for line in text.splitlines() if line.strip()]
    assert len(rows) == len(sdk), (
        f"the --query/--output text projection produced {len(rows)} rows over a {len(sdk)}-resource "
        f"stack; the task derives its count from exactly this pipeline. Rows: {rows!r}"
    )
    assert all(len(r) == 4 for r in rows), (
        f"a text row did not carry the four projected fields: {rows!r} — an emulator that omits one "
        f"(a null ResourceStatus renders as an empty column) shifts every downstream awk field"
    )
    projected = {r[1]: (r[0], r[2]) for r in rows}
    assert projected == sdk, (
        f"the text projection reads {projected!r}, the SDK {sdk!r}"
    )
    queue_rows = [r[2] for r in rows if r[0] == "AWS::SQS::Queue"]
    assert queue_rows == [sdk["Queue"][1]], (
        f"awk-ing the queue's PhysicalResourceId out of the text rows gave {queue_rows!r}, the SDK "
        f"says {sdk['Queue'][1]!r}"
    )


def _aws(ctx, args: list[str]) -> str:
    """Run the AWS CLI with the check's own credentials and endpoint via `ctx.subprocess_env()`."""
    proc = subprocess.run(["aws", *args, "--region", ctx.region], env=ctx.subprocess_env(),
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, (
        f"`aws {' '.join(args)}` exited {proc.returncode}: {proc.stderr[-400:]!r}"
    )
    return proc.stdout


def _summaries(cfn, stack: str) -> list[dict]:
    out: list[dict] = []
    for page in cfn.get_paginator("list_stack_resources").paginate(StackName=stack):
        out.extend(page["StackResourceSummaries"])
    return out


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
        time.sleep(3.0)
    raise AssertionError(f"stack {stack!r} never reached a terminal state within {timeout_s}s; "
                         f"last status was {last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
