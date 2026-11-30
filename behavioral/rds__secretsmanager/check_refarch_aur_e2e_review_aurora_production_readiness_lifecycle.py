"""refarch-aur-e2e-review-aurora-production-readiness-lifecycle."""

from __future__ import annotations

import contextlib
import json
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "refarch-aur-e2e-review-aurora-production-readiness-lifecycle"
GROUP = "deploy-e2e-lifecycle"
SERVICES = ["rds", "secretsmanager"]

#: Four phases, in execution order. `setup`, `pre_invoke` and `post_invoke` are OMITTED because the
#: task has no hook for any of them;
#: the report's lifecycle.phases_omitted carries a reason for each.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "cfn-aurora-serverless" / "template.json"

# ===== inlined from estate/trajectory.py (formerly loaded by path) =====
# Two CLI steps are deliberately NOT in OPS:
# `rds.DescribeDBInstances` (there is no DB instance; every audited property is cluster-level) and
# `cloudformation.ListStackResources` (the CLI finds the secret ARN through the stack's resources
# because it does not know it; the check holds it as a stack OUTPUT, which is the same derivation with
# one fewer hop). `TRAJECTORY_UPSTREAM_ARGV` lists both; no step executes it.

#: The exact sequence the solve phase must fire, in order. Graded (`assert fired == TRAJECTORY_OPS`).
TRAJECTORY_OPS = (
    "rds.DescribeDBClusters",
    "cloudformation.GetTemplate",
    "secretsmanager.DescribeSecret",
)

TRAJECTORY_UPSTREAM_ARGV = (
    ("aws", "rds", "describe-db-clusters", "--db-cluster-identifier", "$CLUSTER_ID",
     "--query", "DBClusters[0]"),
    ("aws", "rds", "describe-db-instances", "--db-instance-identifier", "$WRITER_ID",
     "--query", "DBInstances[0].DBInstanceClass"),
    ("aws", "cloudformation", "list-stack-resources", "--stack-name", "$STACK_NAME",
     "--query", "StackResourceSummaries[].[ResourceType,LogicalResourceId,PhysicalResourceId]"),
    ("aws", "cloudformation", "get-template", "--stack-name", "$STACK_NAME",
     "--query", "TemplateBody"),
    ("aws", "secretsmanager", "describe-secret", "--secret-id", "$SECRET_ARN"),
)

#: The four findings the audit derives, as the KEYS the solve phase must produce.
#: Names only -- the values are derived at run time against the deployed estate, because a frozen
#: value would turn a derivation test into a constant.
TRAJECTORY_FINDINGS = (
    "deletion_exposure",
    "credential_hygiene",
    "scaling_ceiling",
    "read_path_isolation",
)

_CLUSTER_DEADLINE_S = 900  # cluster create + audit + unprotect + stack delete, all polled


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """The Aurora estate deploys with deletion protection on; the audit trajectory derives all four
    production-readiness findings from the deployed cluster, its stack's template and its secret.
    Cleanup clears the one flag that would otherwise leave the stack undeletable, so destroy succeeds.
    """
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        assert est["cluster"] and est["secret"], (
            f"the stack must output the cluster identifier and the secret ARN, it output {est!r}"
        )
        cluster = _poll(
            lambda: ctx.client("rds").describe_db_clusters(
                DBClusterIdentifier=est["cluster"])["DBClusters"][0],
            lambda c: c["Status"] == "available",
            timeout_s=600.0, interval_s=5.0, description=f"cluster {est['cluster']} available",
        )
        assert cluster["Status"] == "available", (
            f"the deployed cluster must be available, it is {cluster['Status']!r}"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, est)
        assert fired == TRAJECTORY_OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {TRAJECTORY_OPS!r}"
        )
        assert sorted(answer) == sorted(TRAJECTORY_FINDINGS), (
            f"the audit must derive exactly the four findings {sorted(TRAJECTORY_FINDINGS)!r}, it "
            f"derived {sorted(answer)!r}"
        )

        # finding 1 -- deletion exposure: the flag AND the template policies, from two services
        exposure = answer["deletion_exposure"]
        assert exposure["deletion_protection"] is True, (
            f"this estate deploys WITH protection on, so the audit must read it as True; got "
            f"{exposure['deletion_protection']!r}"
        )
        assert exposure["cluster_deletion_policy"] == "Delete", (
            f"the deployed stack's cluster carries DeletionPolicy Delete and GetTemplate must say "
            f"so; got {exposure['cluster_deletion_policy']!r}"
        )
        assert exposure["cluster_update_replace_policy"] == "Delete", (
            f"UpdateReplacePolicy is a separate policy and must also read Delete, got "
            f"{exposure['cluster_update_replace_policy']!r}"
        )
        assert exposure["secret_deletion_policy"] == "Delete", (
            f"the master secret carries the same policy as the cluster -- that pair IS the finding; "
            f"got {exposure['secret_deletion_policy']!r}"
        )

        # finding 2 -- credential hygiene, derived from the secret, not the cluster
        hygiene = answer["credential_hygiene"]
        assert hygiene["rotation_enabled"] is None, (
            f"an unrotated secret must report NO RotationEnabled (absent, which boto3 renders as "
            f"None) -- not False; got {hygiene['rotation_enabled']!r}"
        )
        assert hygiene["rotation_lambda"] is None, (
            f"no rotation function may be attached, got {hygiene['rotation_lambda']!r}"
        )
        assert hygiene["managed_by_rds"] is False, (
            f"the cluster's password was passed by hand, so no MasterUserSecret may exist; got "
            f"{hygiene['managed_by_rds']!r}"
        )
        assert hygiene["master_username"] == "dbadmin", (
            f"the audited master username came back {hygiene['master_username']!r}"
        )

        # finding 3 -- the scaling ceiling
        ceiling = answer["scaling_ceiling"]
        assert ceiling == {"MinCapacity": 0.5, "MaxCapacity": 1.0}, (
            f"the deployed ACU range must be the declared 0.5-1, got {ceiling!r}"
        )

        # finding 4 -- read-path isolation, the derivation the prose reasons from
        reads = answer["read_path_isolation"]
        assert reads["instance_count"] == 0, (
            f"this carve creates no DB instance, so the audit must count 0; got "
            f"{reads['instance_count']!r}"
        )
        assert reads["reader_count"] == 0, (
            f"there are no reader instances behind the reader endpoint, got {reads['reader_count']!r}"
        )
        assert reads["reader_endpoint"] and reads["reader_endpoint"] != reads["writer_endpoint"], (
            f"a reader endpoint must exist and differ from the writer's even with no readers: "
            f"{reads!r}"
        )
        assert "cluster-ro-" in reads["reader_endpoint"], (
            f"the reader endpoint must carry the cluster-ro- infix, got {reads['reader_endpoint']!r}"
        )

    with j.phase("cleanup"):
        # LOAD-BEARING, and it is the point of this lifecycle: the deployed cluster has
        # DeletionProtection=true, which real AWS refuses to delete, so phase 4 DELETE_FAILEDs unless
        # this phase clears it.
        rds = ctx.client("rds")
        before = rds.describe_db_clusters(DBClusterIdentifier=est["cluster"])["DBClusters"][0]
        assert before["DeletionProtection"] is True, (
            f"cleanup must find the protection it is here to clear, it found "
            f"{before['DeletionProtection']!r}"
        )
        blocked_code, blocked_message = _absent_code(lambda: rds.delete_db_cluster(
            DBClusterIdentifier=est["cluster"], SkipFinalSnapshot=True
        ))
        assert blocked_code == "InvalidParameterCombination", (
            f"before cleanup, deleting the cluster must be refused InvalidParameterCombination -- "
            f"that refusal is exactly what makes this phase load-bearing; got {blocked_code!r}"
        )
        assert blocked_message == (
            "Cannot delete protected Cluster, please disable deletion protection and try again."
        ), f"unexpected message for the blocked delete: {blocked_message!r}"
        rds.modify_db_cluster(
            DBClusterIdentifier=est["cluster"], DeletionProtection=False, ApplyImmediately=True
        )
        after = _poll(
            lambda: rds.describe_db_clusters(
                DBClusterIdentifier=est["cluster"])["DBClusters"][0]["DeletionProtection"],
            lambda p: p is False,
            timeout_s=300.0, interval_s=5.0, description=f"{est['cluster']} unprotected",
        )
        assert after is False, f"cleanup left the cluster protected: {after!r}"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        code, message = _absent_code(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert code == "ValidationError", (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {code!r}) -- the delete did not release them"
        )
        assert message == f"Stack with id {est['stack']} does not exist", (
            f"unexpected message for the deleted stack's DescribeStackResources: {message!r}"
        )
        cluster_code, cluster_message = _absent_code(lambda: ctx.client("rds").describe_db_clusters(
            DBClusterIdentifier=est["cluster"]
        ))
        assert cluster_code == "DBClusterNotFoundFault", (
            f"the cluster must be gone once its stack is, DescribeDBClusters answered "
            f"{cluster_code!r}"
        )
        assert cluster_message == f"DBCluster {est['cluster']} not found.", (
            f"unexpected message for the deleted cluster's DescribeDBClusters: {cluster_message!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check."""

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
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _poll(probe, predicate, *, timeout_s=300.0, interval_s=5.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_code(fn) -> tuple[str, str | None]:
    """The (code, message) fn() raises; a success fails the check -- for asserting an ABSENCE or a
    refusal."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _solve(ctx, est: dict) -> tuple[dict, tuple[str, ...]]:
    """The frozen audit trajectory. Returns the four derived findings and the ops that fired.

    The DERIVATION is computed here against values read at run time; nothing about the answer is
    frozen, because a frozen derived value would turn this into a constant that passes against an
    emulator returning the wrong state.
    """
    fired: list[str] = []

    fired.append("rds.DescribeDBClusters")
    cluster = ctx.client("rds").describe_db_clusters(
        DBClusterIdentifier=est["cluster"])["DBClusters"][0]

    fired.append("cloudformation.GetTemplate")
    body = ctx.client("cloudformation").get_template(StackName=est["stack"])["TemplateBody"]
    resources = (body if isinstance(body, dict) else json.loads(body))["Resources"]

    fired.append("secretsmanager.DescribeSecret")
    secret = ctx.client("secretsmanager").describe_secret(SecretId=est["secret"])

    members = cluster["DBClusterMembers"]
    answer = {
        "deletion_exposure": {
            "deletion_protection": cluster["DeletionProtection"],
            "cluster_deletion_policy": resources["AuroraCluster"].get("DeletionPolicy"),
            "cluster_update_replace_policy": resources["AuroraCluster"].get("UpdateReplacePolicy"),
            "secret_deletion_policy": resources["MasterSecret"].get("DeletionPolicy"),
        },
        "credential_hygiene": {
            "rotation_enabled": secret.get("RotationEnabled"),
            "rotation_lambda": secret.get("RotationLambdaARN"),
            "managed_by_rds": "MasterUserSecret" in cluster,
            "master_username": cluster["MasterUsername"],
        },
        "scaling_ceiling": cluster["ServerlessV2ScalingConfiguration"],
        "read_path_isolation": {
            "instance_count": len(members),
            "reader_count": sum(1 for m in members if not m["IsClusterWriter"]),
            "writer_endpoint": cluster["Endpoint"],
            "reader_endpoint": cluster["ReaderEndpoint"],
        },
    }
    return answer, tuple(fired)


def _newest_aurora_postgres_version(ctx) -> str:
    """The newest Aurora PostgreSQL 16.x version this region offers (derived, never pinned)."""
    rds = ctx.client("rds")
    versions: list[str] = []
    if rds.can_paginate("describe_db_engine_versions"):
        for page in rds.get_paginator("describe_db_engine_versions").paginate(
            Engine="aurora-postgresql"
        ):
            versions.extend(v["EngineVersion"] for v in page["DBEngineVersions"])
    else:
        versions = [v["EngineVersion"]
                    for v in rds.describe_db_engine_versions(Engine="aurora-postgresql")
                    ["DBEngineVersions"]]
    sixteen = [v for v in versions if v.startswith("16.")]
    assert sixteen, f"no Aurora PostgreSQL 16.x version offered here; saw {versions!r}"
    return sixteen[-1]


def _deploy_estate(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create (S6) and return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-aur-e2e-")
    prefix = ctx.unique_name("sim2real-aur-est-")
    engine_version = _newest_aurora_postgres_version(ctx)
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, so the net stays a real destroy for the check lint.

        Clears deletion protection first: the graded path does that in phase 3, but the NET can fire
        from anywhere -- including before phase 3 ran -- and CloudFormation cannot delete a protected
        cluster.
        """
        if state["deleted"] is not None:
            return state["deleted"]
        _unprotect(ctx, f"{prefix}-cluster")
        cfn.delete_stack(StackName=stack)
        _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
              timeout_s=600.0, interval_s=10.0, description=f"stack {stack} deleted")
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        rc = _delete()
        if rc != 0:
            raise AssertionError(f"stack {stack} did not reach DELETE_COMPLETE during teardown")

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[
            {"ParameterKey": "NamePrefix", "ParameterValue": prefix},
            {"ParameterKey": "EngineVersion", "ParameterValue": engine_version},
            {"ParameterKey": "MasterPassword", "ParameterValue": "Sim2Real-Passw0rd-1234"},
        ],
        Tags=[{"Key": "sim2real", "Value": "refarch-aur"}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=600.0, interval_s=10.0, description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE -- read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {
        "stack": stack,
        "cluster": outs.get("ClusterIdentifier", ""),
        "secret": outs.get("SecretArn", ""),
        "destroy": _delete,
    }


def _unprotect(ctx, cluster_id: str) -> None:
    """Clear deletion protection before the teardown's delete_stack, for the cluster this check
    created; returns only once the cluster is already gone."""
    from botocore.exceptions import ClientError

    try:
        cluster = ctx.client("rds").describe_db_clusters(
            DBClusterIdentifier=cluster_id)["DBClusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return
        raise
    if cluster.get("DeletionProtection"):
        ctx.client("rds").modify_db_cluster(
            DBClusterIdentifier=cluster_id, DeletionProtection=False, ApplyImmediately=True
        )


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
