"""gjwr-same-stack-name-deploys-per-region-with-region-scoped-exports."""

from __future__ import annotations

import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gjwr-same-stack-name-deploys-per-region-with-region-scoped-exports"
GROUP = "cross-region-exports"
SERVICES = ["cloudformation"]


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """One stack name deploys in two regions at once, since stack and export names are regional:
    each copy's Ref AWS::Region output is its own region, and each region's ListExports lists the
    shared export name exactly once with that region's value."""
    regions = (ctx.region, _other_region(ctx))
    name = ctx.unique_name("sim2real-gjwr-twin-")
    for region in regions:
        st = _stack(ctx, region, name, _EXPORTER)
        assert st == "CREATE_COMPLETE", f"stack {name!r} in {region} ended {st!r}"

    export_name = f"{name}-DeploymentRegion"
    for region in regions:
        cfn = ctx.client("cloudformation", region=region)
        out = _outputs(cfn, name).get("DeploymentRegion")
        assert out == region, f"{region}: Ref AWS::Region resolved to {out!r}"
        listed = _exports(cfn, name)
        assert listed == {export_name: region}, (
            f"{region}: ListExports under {name!r} is {listed!r}, expected {{{export_name!r}: {region!r}}}"
        )


#: A WaitConditionHandle is a free, instant placeholder, so only template evaluation and exports run.
_EXPORTER = {
    "Resources": {"Anchor": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
    "Outputs": {"DeploymentRegion": {
        "Value": {"Ref": "AWS::Region"},
        "Export": {"Name": {"Fn::Sub": "${AWS::StackName}-DeploymentRegion"}}}},
}


def _importer(export_name: str) -> dict:
    return {
        "Resources": {"Anchor": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
        "Outputs": {"Imported": {"Value": {"Fn::ImportValue": export_name}}},
    }


_TERMINAL = ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
             "DELETE_COMPLETE", "DELETE_FAILED", "GONE")
_STACK_DEADLINE_S = 300


def _other_region(ctx) -> str:
    """The second region of the pair, derived from ctx.region so the pair never collapses to one."""
    # Region literals are deliberate: any two distinct commercial regions test the same claim.
    return "us-east-1" if ctx.region != "us-east-1" else "us-west-2"


def _status(cfn, stack: str) -> str:
    try:
        return cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise


def _settle(cfn, stack: str, *, done=_TERMINAL) -> str:
    """Poll to ANY terminal status within a bounded deadline, so a failure reports its status."""
    deadline = time.monotonic() + _STACK_DEADLINE_S
    while True:
        status = _status(cfn, stack)
        if status in done or time.monotonic() >= deadline:
            return status
        time.sleep(3)


def _stack(ctx, region: str, name: str, body: dict) -> str:
    """CreateStack in `region`, with a delete-and-wait cleanup registered before the create."""
    cfn = ctx.client("cloudformation", region=region)

    def _net() -> None:
        try:
            cfn.delete_stack(StackName=name)
            final = _settle(cfn, name, done=("GONE", "DELETE_COMPLETE", "DELETE_FAILED"))
            if final not in ("GONE", "DELETE_COMPLETE"):
                raise RuntimeError(f"stack {name} in {region} ended {final}")
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            raise RuntimeError(
                f"stack {name} in {region}: {type(exc).__name__}: {exc}"
            ) from exc

    ctx.on_cleanup(_net)
    cfn.create_stack(StackName=name, TemplateBody=json.dumps(body),
                     Tags=[{"Key": "sim2real", "Value": "glue-job-wrong-deployment-region"}])
    return _settle(cfn, name)


def _outputs(cfn, stack: str) -> dict:
    return {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs") or []}


def _exports(cfn, prefix: str) -> dict:
    """Every export whose name starts with `prefix`, paginated (the account may hold other exports)."""
    out: dict = {}
    for page in cfn.get_paginator("list_exports").paginate():
        out.update({e["Name"]: e["Value"] for e in page.get("Exports") or [] if e["Name"].startswith(prefix)})
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
