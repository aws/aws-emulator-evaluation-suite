"""gjwr-import-of-another-regions-export-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gjwr-import-of-another-regions-export-rejected"
GROUP = "cross-region-exports"
SERVICES = ["cloudformation"]


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """Fn::ImportValue cannot reach an export published by a stack in another region.

    Exports are a REGIONAL registry: the same-region importer reaches CREATE_COMPLETE while the
    identical importer one region over rolls back and the export stays absent from ListExports there.
    """
    deployed, expected = _other_region(ctx), ctx.region
    exporter = ctx.unique_name("sim2real-gjwr-exp-")
    # Registered first so LIFO deletes it LAST: an export still imported cannot be removed.
    st = _stack(ctx, deployed, exporter, _EXPORTER)
    assert st == "CREATE_COMPLETE", f"the exporter stack in {deployed} ended {st!r}"
    export_name = f"{exporter}-DeploymentRegion"

    local = f"{exporter}-imp-local"
    st_local = _stack(ctx, deployed, local, _importer(export_name))
    assert st_local == "CREATE_COMPLETE", f"the same-region importer (control) ended {st_local!r}"
    got = _outputs(ctx.client("cloudformation", region=deployed), local).get("Imported")
    assert got == deployed, f"the same-region importer imported {got!r}, expected {deployed!r}"

    foreign = f"{exporter}-imp-foreign"
    st_foreign = _stack(ctx, expected, foreign, _importer(export_name))
    assert st_foreign == "ROLLBACK_COMPLETE", (
        f"an importer in {expected} of an export published in {deployed} ended {st_foreign!r}, "
        f"expected ROLLBACK_COMPLETE — exports are region-scoped"
    )

    seen_deployed = _exports(ctx.client("cloudformation", region=deployed), exporter)
    assert seen_deployed == {export_name: deployed}, (
        f"ListExports in {deployed} is {seen_deployed!r}, expected {{{export_name!r}: {deployed!r}}}"
    )
    seen_expected = _exports(ctx.client("cloudformation", region=expected), exporter)
    assert export_name not in seen_expected, (
        f"ListExports in {expected} shows {export_name!r} ({seen_expected[export_name]!r}), "
        f"but it was only ever published in {deployed}"
    )


#: An exporter with no billable or slow resource: a WaitConditionHandle is a pure CloudFormation
#: placeholder, so the stack exercises the template evaluator and the export registry and nothing else.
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
    # Region literals, deliberately: the pair is the check's subject, not a resource location; any
    # two distinct commercial regions grade the same claim.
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
    """CreateStack in `region`, with a delete-and-wait registered BEFORE the create (S6)."""
    cfn = ctx.client("cloudformation", region=region)

    def _net() -> None:
        cfn.delete_stack(StackName=name)
        final = _settle(cfn, name, done=("GONE", "DELETE_COMPLETE", "DELETE_FAILED"))
        if final not in ("GONE", "DELETE_COMPLETE"):
            raise RuntimeError(f"stack {name} in {region} ended {final}")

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
