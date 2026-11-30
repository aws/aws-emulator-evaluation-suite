"""e2e-gjwr-glue-job-wrong-deployment-region-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-gjwr-glue-job-wrong-deployment-region-lifecycle"

#: Both `e2e` and `lifecycle` (the check lint); the leading `deploy` makes the check lint require deployments/.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT services. cloudformation is both infrastructure of the replay AND a subject
#: here: the diagnosis itself resolves the job's owning stack through DescribeStackResources.
SERVICES = ["cloudformation", "glue", "iam", "s3"]

#: The task ships no pre_invoke/ or post_invoke/ hook and the stack it carves from has no
#: setup script and no BucketDeployment, so it is a four-phase lifecycle.
PHASES = ("deploy", "solve", "cleanup", "destroy")


class _Trajectory:
    """The fixed discovery sequence, as SDK operations.

    Each op is (service, operation, which-region) with the region named by ROLE — "expected" or
    "deployed" — so the sequence is the same whatever the check's region is. The sweep visits the
    expected region first and finds nothing there, then the deployed region, and stops at the first
    hit. ARGV is the equivalent CLI command of each op, for reference only; never executed.
    """

    OPS = (
        ("glue", "ListJobs", "expected"),
        ("glue", "ListJobs", "deployed"),
        ("glue", "GetJob", "deployed"),
        ("glue", "ListJobs", "expected"),
        ("cloudformation", "DescribeStackResources", "deployed"),
        ("cloudformation", "DescribeStackResources", "deployed"),
        ("glue", "ListJobs", "expected"),
        ("cloudformation", "DescribeStackResources", "expected"),
    )
    ARGV = (
        "aws glue list-jobs --region $r --query \"JobNames[?contains(@, '$JOB_BASENAME')]\"",
        "aws glue list-jobs --region $r --query \"JobNames[?contains(@, '$JOB_BASENAME')]\"",
        "aws glue get-job --region $DEPLOYMENT_REGION --job-name $DEPLOYED_JOB --query Job.Name",
        "aws glue list-jobs --region $EXPECTED_REGION --query \"JobNames[?contains(@, '$JOB_BASENAME')]\"",
        "aws cloudformation describe-stack-resources --region $DEPLOYMENT_REGION --physical-resource-id $DEPLOYED_JOB",
        "aws cloudformation describe-stack-resources --region $DEPLOYMENT_REGION --stack-name $DEPLOY_STACK",
        "aws glue list-jobs --region $EXPECTED_REGION --query \"JobNames[?contains(@, '<etl family>')]\"",
        "aws cloudformation describe-stack-resources --region $EXPECTED_REGION --physical-resource-id $ETL_JOB",
    )


@tags("axis:happy-path", "concern:e2e", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Deploy a job stack in the wrong region plus a same-family decoy in the right one, then
    replay a fixed multi-region discovery sequence that must resolve the misdeployed job to
    its owning stack, role and buckets, and tell the decoy's stack apart, before both are destroyed.
    """
    deployed, expected = _other_region(ctx), ctx.region
    tok = ctx.unique_name("sim2real-gjwr-e2e-")
    base = f"{tok}-RoleReport"
    etl_family = f"{tok}-etl-usage-events"

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        rr = _deploy(ctx, deployed, f"{tok}-rr", _JOB_TEMPLATE, _job_params(tok, expected))
        assert rr["status"] == "CREATE_COMPLETE", f"the job stack in {deployed} ended {rr['status']!r}"
        etl = _deploy(ctx, expected, f"{tok}-etl", _DECOY_TEMPLATE,
                      {"NamePrefix": tok, "JobBaseName": etl_family})
        assert etl["status"] == "CREATE_COMPLETE", f"the decoy stack in {expected} ended {etl['status']!r}"
        recorded = (rr["outputs"].get("DeploymentRegion"), rr["outputs"].get("ExpectedRegion"))
        assert recorded == (deployed, expected), (
            f"the job stack records (DeploymentRegion, ExpectedRegion) = {recorded!r}, "
            f"expected {(deployed, expected)!r}"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, expected, deployed, base, etl_family)
        # The fixed sequence is graded, not decorative.
        assert fired == _Trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_Trajectory.OPS!r}"
        )
        assert answer["deployment_region"] == deployed, (
            f"the sweep located the job in {answer['deployment_region']!r}, expected {deployed!r}"
        )
        assert answer["deployed_job"] == rr["outputs"]["GlueJobName"], (
            f"the sweep found {answer['deployed_job']!r}, the stack created {rr['outputs']['GlueJobName']!r}"
        )
        assert answer["in_expected"] == [], (
            f"{expected} lists {answer['in_expected']!r} for {base!r}; it must hold none"
        )
        assert answer["deploy_stack"] == rr["stack"], (
            f"the job resolved to stack {answer['deploy_stack']!r}, expected {rr['stack']!r}"
        )
        want_role = rr["outputs"]["GlueJobRoleArn"].rsplit("/", 1)[-1]
        assert answer["roles"] == [want_role], (
            f"the stack's IAM roles are {answer['roles']!r}, expected [{want_role!r}]"
        )
        assert answer["bucket_count"] == 3, (
            f"the stack holds {answer['bucket_count']} S3 buckets, the carve declares 3"
        )
        assert answer["etl_job"] == etl["outputs"]["GlueJobName"], (
            f"the expected region's family job is {answer['etl_job']!r}, the decoy created "
            f"{etl['outputs']['GlueJobName']!r}"
        )
        assert answer["etl_stack"] == etl["stack"] and answer["etl_stack"] != answer["deploy_stack"], (
            f"the decoy job resolved to stack {answer['etl_stack']!r}; expected {etl['stack']!r}, "
            f"distinct from {answer['deploy_stack']!r}"
        )
        # Outside the sequence: the misdeployed job's id does not resolve in the expected region.
        code, msg = _absent_error(lambda: ctx.client("cloudformation", region=expected)
                                  .describe_stack_resources(PhysicalResourceId=answer["deployed_job"]))
        assert code == "ValidationError", (
            f"{expected}: the {deployed} job's physical id resolved here (got {code!r})"
        )
        want_msg = f"Stack for {answer['deployed_job']} does not exist"
        assert msg == want_msg, (
            f"{expected}: the physical-id lookup failure reads {msg!r}, expected {want_msg!r}"
        )

    with j.phase("cleanup"):
        # COSMETIC here: nothing in this task writes to the buckets, so the carved autoDeleteObjects
        # step finds them empty and destroy does not depend on it. Graded anyway, because it is the
        # phase the stack's custom resource performs and an emulator's ListObjectVersions must agree.
        buckets = answer["buckets"]
        assert len(buckets) == 3, f"cleanup found buckets {buckets!r}, expected the stack's 3"
        left = {b: _empty(ctx, deployed, b) for b in buckets}
        assert left == {b: 0 for b in buckets}, f"cleanup left object versions behind: {left!r}"

    with j.phase("destroy"):
        for est in (etl, rr):
            assert est["destroy"]() == 0, f"stack {est['stack']} in {est['region']} did not reach DELETE_COMPLETE"
            code, msg = _absent_error(lambda e=est: ctx.client("cloudformation", region=e["region"])
                                      .describe_stack_resources(StackName=e["stack"]))
            assert code == "ValidationError", (
                f"{est['region']}: CloudFormation still describes resources for the deleted stack "
                f"{est['stack']!r} (got {code!r})"
            )
            want_msg = f"Stack with id {est['stack']} does not exist"
            assert msg == want_msg, (
                f"{est['region']}: the deleted-stack lookup reads {msg!r}, expected {want_msg!r}"
            )
            assert est["destroy"]() == 0, f"a second destroy of {est['stack']} must be a clean no-op"


def _solve(ctx, expected: str, deployed: str, base: str, etl_family: str) -> tuple[dict, tuple]:
    """Return (what it derived, the ops it fired).

    The DERIVATIONS stay live — which region answered, which stack owns the job, how many buckets
    that stack holds — computed from the responses, so a frozen answer cannot mask a wrong one.
    """
    fired: list[tuple[str, str, str]] = []
    where = {"expected": expected, "deployed": deployed}

    def op(service: str, name: str, role: str):
        fired.append((service, name, role))
        return ctx.client(service, region=where[role])

    answer: dict = {"deployment_region": "", "deployed_job": ""}
    for role in ("expected", "deployed"):
        hits = [n for n in _job_names(op("glue", "ListJobs", role)) if base in n]
        if hits:
            assert len(hits) == 1, f"{where[role]}: more than one job matched {base!r}: {hits!r}"
            answer["deployment_region"], answer["deployed_job"] = where[role], hits[0]
            break
    assert answer["deployed_job"], f"no region in {sorted(where.values())!r} lists a job matching {base!r}"

    got = op("glue", "GetJob", "deployed").get_job(JobName=answer["deployed_job"])["Job"]["Name"]
    assert got == answer["deployed_job"], f"GetJob returned {got!r}"
    answer["in_expected"] = sorted(n for n in _job_names(op("glue", "ListJobs", "expected")) if base in n)

    cfn = op("cloudformation", "DescribeStackResources", "deployed")
    answer["deploy_stack"] = _owning_stack(cfn, answer["deployed_job"])
    resources = op("cloudformation", "DescribeStackResources", "deployed").describe_stack_resources(
        StackName=answer["deploy_stack"])["StackResources"]
    answer["roles"] = sorted(r["PhysicalResourceId"] for r in resources if r["ResourceType"] == "AWS::IAM::Role")
    answer["buckets"] = sorted(r["PhysicalResourceId"] for r in resources if r["ResourceType"] == "AWS::S3::Bucket")
    answer["bucket_count"] = len(answer["buckets"])

    etl_hits = [n for n in _job_names(op("glue", "ListJobs", "expected")) if etl_family in n]
    assert len(etl_hits) == 1, f"{expected}: the decoy family {etl_family!r} matched {etl_hits!r}"
    answer["etl_job"] = etl_hits[0]
    answer["etl_stack"] = _owning_stack(op("cloudformation", "DescribeStackResources", "expected"),
                                        answer["etl_job"])
    return answer, tuple(fired)


def _empty(ctx, region: str, bucket: str) -> int:
    """Delete every object version and delete marker; return how many remain. NoSuchBucket is 0."""
    s3 = ctx.client("s3", region=region)
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        remaining = 0
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            remaining += len(page.get("Versions") or []) + len(page.get("DeleteMarkers") or [])
        return remaining
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check (see lifecycle-authoring)."""

    def __init__(self, phases: tuple[str, ...]) -> None:
        self.phases, self.log, self.cur = phases, [], None

    @contextlib.contextmanager
    def phase(self, name: str):
        i, t0 = self.phases.index(name) + 1, time.monotonic()
        self.cur = name
        print(f"  [phase {i}/{len(self.phases)} {name}]", flush=True)
        try:
            yield
        except AssertionError as exc:
            self._note(name, i, t0, "MISMATCH")
            raise AssertionError(f"[phase {i}/{len(self.phases)} {name}] {exc}") from exc
        except Exception as exc:
            self._note(name, i, t0, "ERROR")
            raise _PhaseError(
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}"
            ) from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log), flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} (stopped in {self.cur!r})",
                  flush=True)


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
    """CreateStack in `region`; the destroy is registered BEFORE the create (S6).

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
