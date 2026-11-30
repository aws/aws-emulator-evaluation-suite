"""deploy-gjwr-redeploy-whole-stack-to-expected-region-then-retire-the-misdeployed-one."""

from __future__ import annotations

import sys
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-gjwr-redeploy-whole-stack-to-expected-region-then-retire-the-misdeployed-one"
GROUP = "deploy-region-remediation"
SERVICES = ["cloudformation", "glue", "iam", "s3"]


@tags("axis:happy-path", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """The same region-derived template and stack name deploy in the expected region beside the
    misdeployed copy as a distinct, region-owned estate; deleting the misdeployed stack releases it
    and leaves the expected-region job and stack untouched.
    """
    deployed, expected = _other_region(ctx), ctx.region
    tok = ctx.unique_name("sim2real-gjwr-fix-")
    name = tok  # the stack name is reused in both regions, as a real redeploy would

    old = _deploy(ctx, deployed, name, _JOB_TEMPLATE, _job_params(tok, expected))
    assert old["status"] == "CREATE_COMPLETE", f"the misdeployed copy in {deployed} ended {old['status']!r}"
    assert old["outputs"].get("DeploymentRegion") == deployed, f"outputs: {old['outputs']!r}"

    new = _deploy(ctx, expected, name, _JOB_TEMPLATE, _job_params(tok, expected))
    assert new["status"] == "CREATE_COMPLETE", (
        f"redeploying stack {name!r} in {expected} while the {deployed} copy stands ended "
        f"{new['status']!r}"
    )
    assert new["outputs"].get("DeploymentRegion") == expected, f"outputs: {new['outputs']!r}"

    jobs = {deployed: old["outputs"]["GlueJobName"], expected: new["outputs"]["GlueJobName"]}
    assert jobs[deployed] != jobs[expected] and all(j.endswith(r) for r, j in jobs.items()), (
        f"the two jobs' names do not carry their regions: {jobs!r}"
    )
    for region, job in jobs.items():
        cfn = ctx.client("cloudformation", region=region)
        owner = _owning_stack(cfn, job)
        assert owner == name, f"{region}: job {job!r} resolves to stack {owner!r}, expected {name!r}"
        foreign = jobs[deployed if region == expected else expected]
        code, msg = _absent_error(
            lambda c=cfn, f=foreign: c.describe_stack_resources(PhysicalResourceId=f))
        assert code == "ValidationError", (
            f"{region}: the other region's job {foreign!r} resolved here (got {code!r}); "
            f"stacks are region-scoped"
        )
        want = f"Stack for {foreign} does not exist"
        assert msg == want, f"{region}: the foreign job lookup reads {msg!r}, expected {want!r}"
        served = ctx.client("glue", region=region).get_job(JobName=job)["Job"]["Role"]
        want = (old if region == deployed else new)["outputs"]["GlueJobRoleArn"]
        assert served == want, f"{region}: the job's Role is {served!r}, the stack exported {want!r}"
        bucket = (old if region == deployed else new)["outputs"]["AssetsBucketName"]
        loc = ctx.client("s3").get_bucket_location(Bucket=bucket).get("LocationConstraint") or "us-east-1"
        assert loc == region, f"{region}: the stack's assets bucket {bucket!r} is located in {loc!r}"
    roles = {old["outputs"]["GlueJobRoleArn"], new["outputs"]["GlueJobRoleArn"]}
    assert len(roles) == 2, f"the two copies share an execution role: {sorted(roles)!r}"

    # Retire the misdeployed copy. CloudFormation's own guarantee is the assertion: a deleted stack no
    # longer describes its resources (by NAME — the StackId form keeps answering after deletion).
    assert old["destroy"]() == 0, f"deleting the misdeployed stack in {deployed} did not complete"
    gone, gone_msg = _absent_error(lambda: ctx.client("cloudformation", region=deployed)
                                   .describe_stack_resources(StackName=name))
    assert gone == "ValidationError", (
        f"{deployed}: the deleted stack {name!r} still describes resources (got {gone!r})"
    )
    assert gone_msg == f"Stack with id {name} does not exist", (
        f"{deployed}: DescribeStackResources on the deleted stack reads {gone_msg!r}"
    )
    still = _status(ctx.client("cloudformation", region=expected), name)
    assert still == "CREATE_COMPLETE", f"{expected}: retiring the old copy left the new stack {still!r}"
    survivor = ctx.client("glue", region=expected).get_job(JobName=jobs[expected])["Job"]["Name"]
    assert survivor == jobs[expected], f"{expected}: the redeployed job is served as {survivor!r}"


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


def _absent_error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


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
