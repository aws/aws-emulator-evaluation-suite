"""refarch-aur-protected-cluster-blocks-stack-delete-then-succeeds-after-unprotect."""

from __future__ import annotations

import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "refarch-aur-protected-cluster-blocks-stack-delete-then-succeeds-after-unprotect"
GROUP = "deploy-deletion-policy"
SERVICES = ["rds", "secretsmanager"]

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "cfn-aurora-serverless" / "template.json"
_CLUSTER_ID = "AuroraCluster"
_SECRET_ID = "MasterSecret"


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteStack on a stack whose AWS::RDS::DBCluster carries DeletionProtection=true ends
    DELETE_FAILED naming only that resource -- the cluster survives untouched while the unrelated
    secret is still removed -- and retrying the SAME DeleteStack after disabling protection succeeds.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-resource-rds-dbcluster.html
    """
    cfn = ctx.client("cloudformation")
    rds = ctx.client("rds")
    secretsmanager = ctx.client("secretsmanager")

    engine_version = _newest_aurora_postgres_version(rds)
    prefix = ctx.unique_name("sim2real-aur-dp-")
    stack_name = ctx.unique_name("sim2real-aur-dp-stack-")

    stack_id = cfn.create_stack(
        StackName=stack_name,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[
            {"ParameterKey": "NamePrefix", "ParameterValue": prefix},
            {"ParameterKey": "EngineVersion", "ParameterValue": engine_version},
            {"ParameterKey": "MasterPassword", "ParameterValue": "Sim2Real-Passw0rd-1234"},
        ],
        Tags=[{"Key": "sim2real", "Value": "refarch-aur"}],
    )["StackId"]
    ctx.on_cleanup(lambda: _teardown(ctx, stack_id))

    stack = _wait_stack(cfn, stack_id, "CREATE_COMPLETE", timeout_s=900.0)
    outs = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
    cluster_id, secret_arn = outs["ClusterIdentifier"], outs["SecretArn"]

    cluster = _poll(
        lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0],
        lambda c: c["Status"] == "available",
        timeout_s=300.0, interval_s=5.0, description=f"cluster {cluster_id} available",
    )
    assert cluster["DeletionProtection"] is True, (
        f"the stack's cluster must carry DeletionProtection True before the delete is attempted, "
        f"got {cluster['DeletionProtection']!r}"
    )

    # --- 1. DeleteStack while the cluster is protected: the stack must end DELETE_FAILED, the
    # cluster must survive untouched, and the secret -- which depends on nothing the cluster
    # owns -- must still be removed.
    cfn.delete_stack(StackName=stack_id)
    seen_status: set[str] = set()
    failed = _wait_stack(
        cfn, stack_id, "DELETE_FAILED", timeout_s=600.0,
        on_poll=lambda: seen_status.add(
            rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]["Status"]
        ),
    )
    reason = failed.get("StackStatusReason") or ""
    assert reason == f"The following resource(s) failed to delete: [{_CLUSTER_ID}]. ", (
        f"StackStatusReason does not name only the protected cluster {_CLUSTER_ID!r}: {reason!r}"
    )

    events = _stack_events(cfn, stack_id)
    cluster_events = [
        e for e in events
        if e.get("LogicalResourceId") == _CLUSTER_ID and e.get("ResourceStatus") == "DELETE_FAILED"
    ]
    assert cluster_events, f"no DELETE_FAILED stack event for logical resource {_CLUSTER_ID!r}"
    assert cluster_events[0].get("PhysicalResourceId") == cluster_id, (
        f"DELETE_FAILED event names {cluster_events[0].get('PhysicalResourceId')!r}, expected "
        f"{cluster_id!r}"
    )
    cluster_reason = cluster_events[0].get("ResourceStatusReason") or ""
    assert "deletion protection" in cluster_reason.lower(), (
        f"cluster DELETE_FAILED reason does not cite deletion protection: {cluster_reason!r}"
    )

    still = rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
    seen_status.add(still["Status"])
    assert seen_status == {"available"}, (
        f"protected cluster left 'available' during the refused stack delete: saw "
        f"{sorted(seen_status)!r}"
    )
    assert still["DeletionProtection"] is True, "DeletionProtection changed by a refused stack delete"
    assert still["ClusterCreateTime"] == cluster["ClusterCreateTime"], (
        f"the cluster must not have been replaced: create time moved from "
        f"{cluster['ClusterCreateTime']!r} to {still['ClusterCreateTime']!r}"
    )

    after = _stack_resources(cfn, stack_id)
    assert after[_CLUSTER_ID]["ResourceStatus"] == "DELETE_FAILED", (
        f"{_CLUSTER_ID} resource status {after[_CLUSTER_ID]['ResourceStatus']!r}, expected "
        f"DELETE_FAILED"
    )
    assert after[_SECRET_ID]["ResourceStatus"] == "DELETE_COMPLETE", (
        f"the secret has no dependency on the protected cluster and must still be removed: "
        f"{after[_SECRET_ID]['ResourceStatus']!r}"
    )
    secret_code = _error_code(lambda: secretsmanager.describe_secret(SecretId=secret_arn))
    assert secret_code == "ResourceNotFoundException", (
        f"the secret must already be gone once its own resource reports DELETE_COMPLETE, "
        f"DescribeSecret answered {secret_code!r}"
    )

    # --- 2. UpdateStack on a DELETE_FAILED stack is rejected, and the rejection does not touch
    # protection.
    code, msg = _error(lambda: cfn.update_stack(
        StackName=stack_id,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[
            {"ParameterKey": k, "UsePreviousValue": True}
            for k in ("NamePrefix", "EngineVersion", "MasterPassword")
        ],
    ))
    assert code == "ValidationError", f"UpdateStack on a DELETE_FAILED stack returned {code!r}: {msg!r}"
    assert msg == f"Stack:{stack_id} is in DELETE_FAILED state and can not be updated.", (
        f"UpdateStack rejection does not name the state: {msg!r}"
    )
    status_now = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    assert status_now == "DELETE_FAILED", f"rejected UpdateStack moved the stack to {status_now!r}"
    assert rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0][
        "DeletionProtection"
    ] is True, "a rejected UpdateStack lifted DeletionProtection anyway"

    # --- 3. positive control: disable protection directly, then retry the IDENTICAL DeleteStack
    # call -- it now succeeds, and the cluster stops being describable.
    rds.modify_db_cluster(DBClusterIdentifier=cluster_id, DeletionProtection=False, ApplyImmediately=True)
    _poll(
        lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0][
            "DeletionProtection"
        ],
        lambda p: p is False,
        timeout_s=180.0, interval_s=5.0, description=f"cluster {cluster_id} unprotected",
    )
    cfn.delete_stack(StackName=stack_id)
    _wait_stack(cfn, stack_id, "DELETE_COMPLETE", timeout_s=900.0)

    gone = _poll(
        lambda: _describe_or_code(rds, cluster_id),
        lambda r: r == "DBClusterNotFoundFault",
        timeout_s=300.0, interval_s=10.0, description=f"cluster {cluster_id} no longer describable",
    )
    assert gone == "DBClusterNotFoundFault", (
        f"after the stack's accepted delete, DescribeDBClusters must raise DBClusterNotFoundFault, "
        f"got {gone!r}"
    )


# ===== helpers =====
def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; raises if the call unexpectedly SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but the call succeeded: {result!r}")


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises if the call unexpectedly SUCCEEDS."""
    return _error(fn)[0]


def _describe_or_code(rds, cluster_id: str):
    """The cluster's status, or the error code once it stops existing."""
    from botocore.exceptions import ClientError

    try:
        return rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]["Status"]
    except ClientError as exc:
        return exc.response["Error"]["Code"]


def _newest_aurora_postgres_version(rds) -> str:
    """The newest Aurora PostgreSQL 16.x version this region offers (derived, never hardcoded)."""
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


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _stack_resources(cfn, stack_id: str) -> dict[str, dict]:
    return {
        r["LogicalResourceId"]: r
        for r in cfn.describe_stack_resources(StackName=stack_id)["StackResources"]
    }


def _stack_events(cfn, stack_id: str) -> list[dict]:
    return [
        e
        for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id)
        for e in page["StackEvents"]
    ]


def _wait_stack(cfn, stack_id: str, want: str, timeout_s: float, on_poll=None) -> dict:
    deadline = time.monotonic() + timeout_s
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        status = stack["StackStatus"]
        if status == want:
            return stack
        if not status.endswith("_IN_PROGRESS"):
            failed = [
                (e["LogicalResourceId"], e.get("ResourceStatusReason"))
                for e in _stack_events(cfn, stack_id)[:30]
                if "FAILED" in e["ResourceStatus"]
            ]
            raise AssertionError(f"stack reached {status!r} while waiting for {want!r}: {failed!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {timeout_s}s waiting for {want!r}")
        if on_poll is not None:
            on_poll()
        time.sleep(2)


def _teardown(ctx, stack_id: str) -> None:
    """Unprotect the cluster if the stack left it behind, then delete the stack. A failure raises."""
    from botocore.exceptions import ClientError

    cfn = ctx.client("cloudformation")
    rds = ctx.client("rds")

    try:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return
        raise
    if status == "DELETE_COMPLETE":
        return

    if status != "DELETE_IN_PROGRESS":
        resources = _stack_resources(cfn, stack_id)
        cluster_id = resources.get(_CLUSTER_ID, {}).get("PhysicalResourceId")
        if cluster_id:
            try:
                cluster = rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "DBClusterNotFoundFault":
                    raise
            else:
                if cluster.get("DeletionProtection"):
                    rds.modify_db_cluster(
                        DBClusterIdentifier=cluster_id, DeletionProtection=False, ApplyImmediately=True
                    )
                    _poll(
                        lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster_id)[
                            "DBClusters"
                        ][0]["DeletionProtection"],
                        lambda p: p is False,
                        timeout_s=180.0, interval_s=5.0,
                        description=f"cluster {cluster_id} unprotected at teardown",
                    )
        cfn.delete_stack(StackName=stack_id)
    _wait_stack(cfn, stack_id, "DELETE_COMPLETE", timeout_s=900.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
