"""deploy-gjwr-redeploy-with-region-free-role-name-rejected."""

from __future__ import annotations

import sys
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-gjwr-redeploy-with-region-free-role-name-rejected"
GROUP = "deploy-region-remediation"
SERVICES = ["cloudformation", "glue", "iam", "s3"]


@tags("axis:rejection", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A redeploy whose IAM role name omits the region rolls back (the role namespace is global),
    leaving no job and the misdeployed copy and its role unchanged; a region-qualified name deploys.
    """
    deployed, expected = _other_region(ctx), ctx.region
    tok = ctx.unique_name("sim2real-gjwr-glob-")
    base = f"{tok}-RoleReport"

    old = _deploy(ctx, deployed, f"{tok}-old", _JOB_TEMPLATE, _job_params(tok, expected, "global"))
    assert old["status"] == "CREATE_COMPLETE", f"the misdeployed copy in {deployed} ended {old['status']!r}"
    role_name = old["outputs"]["GlueJobRoleArn"].rsplit("/", 1)[-1]
    assert role_name == f"{tok}-role", f"the global-mode role is named {role_name!r}"
    role_id = ctx.client("iam").get_role(RoleName=role_name)["Role"]["RoleId"]

    clash = _deploy(ctx, expected, f"{tok}-new", _JOB_TEMPLATE, _job_params(tok, expected, "global"))
    # AWS refuses this in pre-deployment validation; failing the Role resource instead also ends
    # ROLLBACK_COMPLETE, so the terminal status is the assertion.
    assert clash["status"] == "ROLLBACK_COMPLETE", (
        f"redeploying with the region-free role name {role_name!r} in {expected} ended "
        f"{clash['status']!r}, expected ROLLBACK_COMPLETE"
    )
    landed = sorted(n for n in _job_names(ctx.client("glue", region=expected)) if base in n)
    assert landed == [], f"{expected}: the rolled-back redeploy left jobs {landed!r}"
    after = ctx.client("iam").get_role(RoleName=role_name)["Role"]["RoleId"]
    assert after == role_id, f"the misdeployed copy's role was replaced: RoleId {role_id!r} -> {after!r}"
    st = _status(ctx.client("cloudformation", region=deployed), f"{tok}-old")
    assert st == "CREATE_COMPLETE", f"the misdeployed copy is {st!r} after the failed redeploy"

    ok = _deploy(ctx, expected, f"{tok}-ok", _JOB_TEMPLATE,
                 {**_job_params(f"{tok}-r", expected, "regional"), "JobBaseName": base})
    assert ok["status"] == "CREATE_COMPLETE", (
        f"the control redeploy with a region-qualified role name ended {ok['status']!r}"
    )
    assert ok["outputs"].get("DeploymentRegion") == expected, f"control outputs: {ok['outputs']!r}"


_HERE = Path(__file__).parent
_JOB_TEMPLATE = _HERE / "deployments" / "glue-job-stack" / "template.json"
_DECOY_TEMPLATE = _HERE / "deployments" / "etl-decoy-stack" / "template.json"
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
        time.sleep(4)


def _absent_code(fn) -> str:
    """The error code fn() raises, or "" when it SUCCEEDS — for asserting an ABSENCE."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return ""


def _deploy(ctx, region: str, stack: str, template: Path, params: dict) -> dict:
    """CreateStack in `region`; the destroy is registered BEFORE the create.

    Returns {"stack", "region", "status", "outputs", "destroy"}. `destroy()` is idempotent by STATE
    and returns 0 on DELETE_COMPLETE, so it is both the graded teardown and the never-raising net.
    """
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation", region=region)
    state = {"deleted": None}

    def _destroy() -> int:
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        final = _settle(cfn, stack, done=("GONE", "DELETE_FAILED"))
        state["deleted"] = 0 if final == "GONE" else 1
        return state["deleted"]

    def _net() -> None:
        try:
            if _destroy() != 0:
                raise RuntimeError(
                    f"stack {stack} in {region} did not reach DELETE_COMPLETE"
                )
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if (
                not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
            ):
                raise RuntimeError(
                    f"stack {stack} in {region}: {type(exc).__name__}: {exc}"
                ) from exc

    ctx.on_cleanup(_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack, TemplateBody=template.read_text(), Capabilities=["CAPABILITY_NAMED_IAM"],
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in params.items()],
        Tags=[{"Key": "sim2real", "Value": "glue-job-wrong-deployment-region"}])
    status = _settle(cfn, stack)
    outputs = {}
    if status == "CREATE_COMPLETE":
        outputs = {o["OutputKey"]: o["OutputValue"]
                   for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs") or []}
    return {"stack": stack, "region": region, "status": status, "outputs": outputs, "destroy": _destroy}


def _job_params(tok: str, expected: str, role_mode: str = "regional") -> dict:
    return {"NamePrefix": tok, "JobBaseName": f"{tok}-RoleReport", "RoleNameMode": role_mode,
            "ExpectedRegion": expected}


def _job_names(glue) -> list[str]:
    """Every job name ListJobs returns, paginated (the account is shared)."""
    names: list[str] = []
    token = None
    while True:
        resp = glue.list_jobs(**({"NextToken": token} if token else {}))
        names.extend(resp.get("JobNames") or [])
        token = resp.get("NextToken")
        if not token:
            return names


def _owning_stack(cfn, physical_id: str) -> str:
    return cfn.describe_stack_resources(PhysicalResourceId=physical_id)["StackResources"][0]["StackName"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
