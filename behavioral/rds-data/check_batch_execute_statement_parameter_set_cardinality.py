"""batch-execute-statement-parameter-set-cardinality."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-execute-statement-parameter-set-cardinality"
GROUP = "rejection"
SERVICES = ["rds-data"]

_DB = "simparitydb"
_USER = "sim2real"
_MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]

# CreateDBCluster to the first accepted Data API statement measures roughly 500 s on AWS; these
# ceilings leave about 2.4x headroom and make up this check's declared deadline.
_MEMBER_WAIT_S = 1200
_CLUSTER_WAIT_S = 600
_SECRET_WAIT_S = 300
_DATA_API_WAIT_S = 300
_TEARDOWN_WAIT_S = 900


# ===== shared helpers =====


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _poll(fn, pred, *, timeout_s, interval_s=2):
    """Poll fn() until pred(value) or the deadline; returns the last value seen."""
    deadline = time.monotonic() + timeout_s
    val = fn()
    while not pred(val):
        if time.monotonic() >= deadline:
            return val
        time.sleep(interval_s)
        val = fn()
    return val


def _instance(rds, inst_id):
    """DescribeDBInstances for one id, or None when it does not exist."""
    try:
        found = rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"]
        return found[0] if found else None
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
            return None
        raise


def _cluster(rds, cl_id):
    """DescribeDBClusters for one id, or None when it does not exist."""
    try:
        found = rds.describe_db_clusters(DBClusterIdentifier=cl_id)["DBClusters"]
        return found[0] if found else None
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBClusterNotFoundFault":
            return None
        raise


def _delete_instance(ctx, rds, inst_id):
    """Delete a cluster member, retrying while it is in a non-deletable state, and wait for it
    to vanish; a cluster with a remaining member cannot be deleted."""
    # A registered cleanup passes ctx=None and waits the full _TEARDOWN_WAIT_S at each step.
    deadline = time.monotonic() + (_TEARDOWN_WAIT_S if ctx is None
                                   else _budget_s(ctx, _TEARDOWN_WAIT_S))
    while True:
        inst = _instance(rds, inst_id)
        if inst is None:
            return
        if inst.get("DBInstanceStatus") == "deleting":
            break
        try:
            rds.delete_db_instance(DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True)
            break
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
                return
            if time.monotonic() >= deadline:
                if ctx is not None and _budget_spent(ctx):
                    raise TimeoutError(
                        f"DeleteDBInstance {inst_id}: the run budget ended first; not graded"
                    ) from exc
                raise
            time.sleep(2)
    left = _poll(lambda: _instance(rds, inst_id), lambda i: i is None,
                 timeout_s=(_TEARDOWN_WAIT_S if ctx is None
                            else _budget_s(ctx, _TEARDOWN_WAIT_S)))
    if left is not None and ctx is not None and _budget_spent(ctx):
        raise TimeoutError(f"cluster member {inst_id} deleted: the run budget ended first; not graded")
    assert left is None, (
        f"cluster member {inst_id} still exists {_TEARDOWN_WAIT_S}s after DeleteDBInstance; "
        f"status {left.get('DBInstanceStatus')!r}"
    )


def _delete_cluster(ctx, rds, cl_id):
    """Delete the cluster with no final snapshot, retrying while the member drains, then wait
    for it to vanish; the managed admin-user secret is deleted with the cluster."""
    # A registered cleanup passes ctx=None and waits the full _TEARDOWN_WAIT_S at each step.
    deadline = time.monotonic() + (_TEARDOWN_WAIT_S if ctx is None
                                   else _budget_s(ctx, _TEARDOWN_WAIT_S))
    while True:
        cluster = _cluster(rds, cl_id)
        if cluster is None:
            return
        if cluster.get("Status") == "deleting":
            break
        try:
            rds.delete_db_cluster(DBClusterIdentifier=cl_id, SkipFinalSnapshot=True)
            break
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "DBClusterNotFoundFault":
                return
            if time.monotonic() >= deadline:
                if ctx is not None and _budget_spent(ctx):
                    raise TimeoutError(
                        f"DeleteDBCluster {cl_id}: the run budget ended first; not graded"
                    ) from exc
                raise
            time.sleep(2)
    left = _poll(lambda: _cluster(rds, cl_id), lambda c: c is None,
                 timeout_s=(_TEARDOWN_WAIT_S if ctx is None
                            else _budget_s(ctx, _TEARDOWN_WAIT_S)))
    if left is not None and ctx is not None and _budget_spent(ctx):
        raise TimeoutError(f"cluster {cl_id} deleted: the run budget ended first; not graded")
    assert left is None, (
        f"cluster {cl_id} still exists {_TEARDOWN_WAIT_S}s after DeleteDBCluster; status "
        f"{left.get('Status')!r}"
    )


def _teardown(ctx, rds, created):
    """Delete whatever _provision_data_api_cluster created, member first; the cluster delete is
    attempted even when the member delete fails, and the first failure is re-raised."""
    try:
        if "member" in created:
            _delete_instance(ctx, rds, created["member"])
    finally:
        if "cluster" in created:
            _delete_cluster(ctx, rds, created["cluster"])


def _network_db_subnet_group(ctx, rds) -> str:
    """A DB subnet group over the shared network's private subnets, deleted once nothing uses it."""
    name = ctx.unique_name("sim2real-net-dbsg-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real shared network",
        SubnetIds=ctx.network().private_subnet_ids,
        Tags=_MANAGED_TAGS,
    )
    ctx.on_cleanup(
        lambda: _delete_when_released(
            lambda: rds.delete_db_subnet_group(DBSubnetGroupName=name),
            ("InvalidDBSubnetGroupStateFault", "InvalidDBSubnetGroupState"),
            ("DBSubnetGroupNotFoundFault",),
        )
    )
    return name


def _delete_when_released(delete, busy_codes, gone_codes, timeout_s=1500.0, interval_s=2.0):
    """Delete a subnet group, retrying while a resource that is being deleted still uses it."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            delete()
            return
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code in gone_codes:
                return
            if code not in busy_codes or time.monotonic() >= deadline:
                raise
        time.sleep(interval_s)


def _provision_data_api_cluster(ctx, rds, data, created):
    """An aurora-postgresql Serverless v2 cluster with the Data API and an RDS-managed secret;
    every id is recorded in `created` as soon as it exists. Returns (cluster_arn, secret_arn)."""
    versions = rds.describe_db_engine_versions(
        Engine="aurora-postgresql", DefaultOnly=True
    ).get("DBEngineVersions", [])
    assert versions, (
        "no aurora-postgresql engine version is orderable in "
        f"{ctx.region!r} — the Data API cannot be exercised here"
    )
    version = versions[0]["EngineVersion"]

    subnet_group = _network_db_subnet_group(ctx, rds)
    cl_id = ctx.unique_name("sim2real-behav-rdc-")
    rds.create_db_cluster(
        DBClusterIdentifier=cl_id,
        Engine="aurora-postgresql",
        EngineVersion=version,
        MasterUsername=_USER,
        ManageMasterUserPassword=True,
        DatabaseName=_DB,
        EnableHttpEndpoint=True,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 4.0},
        BackupRetentionPeriod=1,
        DeletionProtection=False,
        DBSubnetGroupName=subnet_group,
        Tags=_MANAGED_TAGS,
    )
    created["cluster"] = cl_id
    ctx.on_cleanup(lambda: _delete_cluster(None, rds, cl_id))

    member_id = ctx.unique_name("sim2real-behav-rdw-")
    rds.create_db_instance(
        DBInstanceIdentifier=member_id,
        DBClusterIdentifier=cl_id,
        Engine="aurora-postgresql",
        DBInstanceClass="db.serverless",
        PubliclyAccessible=False,
        Tags=_MANAGED_TAGS,
    )
    created["member"] = member_id
    ctx.on_cleanup(lambda: _delete_instance(None, rds, member_id))

    member = _poll(
        lambda: _instance(rds, member_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available",
        timeout_s=_budget_s(ctx, _MEMBER_WAIT_S),
    )
    if not (member is not None and member.get("DBInstanceStatus") == "available") and _budget_spent(ctx):
        raise TimeoutError(f"writer {member_id} available: the run budget ended first; not graded")
    assert member is not None and member.get("DBInstanceStatus") == "available", (
        f"the writer {member_id} did not reach 'available' within {_MEMBER_WAIT_S}s; last "
        f"status {(member or {}).get('DBInstanceStatus')!r}"
    )

    cluster = _poll(
        lambda: _cluster(rds, cl_id),
        lambda c: c is not None and c.get("Status") == "available",
        timeout_s=_budget_s(ctx, _CLUSTER_WAIT_S),
    )
    if not (cluster is not None and cluster.get("Status") == "available") and _budget_spent(ctx):
        raise TimeoutError(f"cluster {cl_id} available: the run budget ended first; not graded")
    assert cluster is not None and cluster.get("Status") == "available", (
        f"cluster {cl_id} did not reach 'available'; last "
        f"{(cluster or {}).get('Status')!r}"
    )
    assert cluster.get("HttpEndpointEnabled") is True, (
        "the cluster must report HttpEndpointEnabled=True after EnableHttpEndpoint=True; got "
        f"{cluster.get('HttpEndpointEnabled')!r}"
    )

    secret_arn = (cluster.get("MasterUserSecret") or {}).get("SecretArn")
    assert secret_arn, (
        "a managed admin-user password must publish its secret ARN; got "
        f"{cluster.get('MasterUserSecret')!r}"
    )
    secret_status = _poll(
        lambda: ((_cluster(rds, cl_id) or {}).get("MasterUserSecret") or {}).get(
            "SecretStatus"
        ),
        lambda s: s == "active",
        timeout_s=_budget_s(ctx, _SECRET_WAIT_S),
    )
    if secret_status != "active" and _budget_spent(ctx):
        raise TimeoutError("managed admin-user secret active: the run budget ended first; not graded")
    assert secret_status == "active", (
        f"the managed admin-user secret must become 'active'; it is {secret_status!r}"
    )

    cluster_arn = cluster["DBClusterArn"]
    # Any refusal is retried to the deadline, then reported verbatim: a cold endpoint must not
    # discard the provision, and no error-code allowlist can hide a persistent refusal.
    deadline = time.monotonic() + _budget_s(ctx, _DATA_API_WAIT_S)
    warm = None
    while time.monotonic() < deadline:
        try:
            data.execute_statement(resourceArn=cluster_arn, secretArn=secret_arn,
                                   database=_DB, sql="SELECT 1")
            warm = True
            break
        except ClientError as exc:
            warm = exc
            time.sleep(2)
    if warm is not True and _budget_spent(ctx):
        raise TimeoutError(f"Data API first statement on {cluster_arn}: the run budget ended first; not graded")
    assert warm is True, (
        f"the Data API never accepted a trivial statement on {cluster_arn} within "
        f"{_DATA_API_WAIT_S}s; the last refusal was {warm!r}"
    )
    return cluster_arn, secret_arn


def _refusal(fn):
    """The ClientError fn() raised. Raises AssertionError if the call SUCCEEDED — a target
    accepting a call the service refuses is the strongest signal here, and a falsy sentinel would
    disguise it as a mere error-code mismatch."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(
        f"the call was ACCEPTED and returned "
        f"{ {k: v for k, v in resp.items() if k != 'ResponseMetadata'} !r}"
    )


def _code(exc) -> str:
    return exc.response.get("Error", {}).get("Code", "")


def _message(exc) -> str:
    return exc.response.get("Error", {}).get("Message", "")
# ===== end shared helpers =====

_TABLE = "sim2real_behav_batch_cardinality"


def _grade(data, resource_arn, secret_arn) -> None:
    """Every assertion this check makes, against an already-provisioned Data API cluster."""

    def ex(sql, **kw):
        return data.execute_statement(resourceArn=resource_arn, secretArn=secret_arn,
                                      database=_DB, sql=sql, **kw)

    def values():
        resp = ex(f"SELECT v FROM {_TABLE} ORDER BY id")
        return [r[0]["stringValue"] for r in resp.get("records") or []]

    ex(f"CREATE TABLE {_TABLE} (id serial PRIMARY KEY, v text)")
    assert values() == [], f"the table must start empty; it holds {values()!r}"

    # --- (1) Positive control: one ordinary parameterSet runs the statement once. A postgres
    # SERIAL column is not a reportable generatedFields arm (that is MySQL AUTO_INCREMENT only),
    # so cardinality is read back from the table, not from the response.
    one_set = data.batch_execute_statement(
        resourceArn=resource_arn, secretArn=secret_arn, database=_DB,
        sql=f"INSERT INTO {_TABLE} (v) VALUES (:v)",
        parameterSets=[[{"name": "v", "value": {"stringValue": "a"}}]],
    )
    assert one_set["updateResults"] == [{"generatedFields": []}], (
        f"one ordinary parameterSet must apply exactly once, reporting one empty "
        f"generatedFields entry (postgres has no generatedFields arm); got "
        f"{one_set['updateResults']!r}"
    )
    assert values() == ["a"], f"one row must exist after the control batch; table holds {values()!r}"

    # --- (2) The documented no-parameter form: ONE empty parameter set runs the SQL exactly
    # once, same as ExecuteStatement would, even though the statement binds nothing.
    one_empty = data.batch_execute_statement(
        resourceArn=resource_arn, secretArn=secret_arn, database=_DB,
        sql=f"INSERT INTO {_TABLE} (v) VALUES ('b')",
        parameterSets=[[]],
    )
    assert one_empty["updateResults"] == [{"generatedFields": []}], (
        f"a single EMPTY parameter set must still run the statement exactly once; got "
        f"{one_empty['updateResults']!r}"
    )
    assert values() == ["a", "b"], f"the empty-set batch must add exactly one row; table holds {values()!r}"

    # --- (3) Two empty parameter sets run the SQL exactly twice: the cardinality is the
    # length of parameterSets, not a boolean "has parameters".
    two_empty = data.batch_execute_statement(
        resourceArn=resource_arn, secretArn=secret_arn, database=_DB,
        sql=f"INSERT INTO {_TABLE} (v) VALUES ('c')",
        parameterSets=[[], []],
    )
    assert two_empty["updateResults"] == [{"generatedFields": []}, {"generatedFields": []}], (
        f"two empty parameter sets must run the statement twice, reporting two updateResults "
        f"entries; got {two_empty['updateResults']!r}"
    )
    assert values() == ["a", "b", "c", "c"], (
        f"the two-empty-set batch must add exactly two rows; table holds {values()!r}"
    )

    # --- (4) A completely EMPTY parameterSets list — zero sets, not one empty set — is NOT
    # refused and is not a zero-row no-op either: the service collapses it to the same single
    # run as [[]], where a loop that runs once per set would run zero times.
    zero_sets = data.batch_execute_statement(
        resourceArn=resource_arn, secretArn=secret_arn, database=_DB,
        sql=f"INSERT INTO {_TABLE} (v) VALUES ('z')",
        parameterSets=[],
    )
    assert zero_sets["updateResults"] == [{"generatedFields": []}], (
        f"an empty parameterSets LIST must collapse to exactly one run, the same as a single "
        f"empty SET; got {zero_sets['updateResults']!r}"
    )
    assert values() == ["a", "b", "c", "c", "z"], (
        f"the empty-list batch must have added exactly the one 'z' row; table holds {values()!r}"
    )

    # --- (5) Break exactly one thing: a batch of two HETEROGENEOUS sets where the second omits
    # a placeholder the first one bound. The whole batch is refused with the same
    # ValidationException ExecuteStatement raises for an unbound placeholder, and neither set's
    # row survives — the per-set parameter check runs for every set before either one is applied.
    heterogeneous = _refusal(lambda: data.batch_execute_statement(
        resourceArn=resource_arn, secretArn=secret_arn, database=_DB,
        sql=f"INSERT INTO {_TABLE} (v) VALUES (:v)",
        parameterSets=[[{"name": "v", "value": {"stringValue": "e"}}],
                       [{"name": "nope", "value": {"stringValue": "f"}}]],
    ))
    assert _code(heterogeneous) == "ValidationException", (
        f"a batch whose second set leaves :v unbound must be refused with ValidationException; "
        f"got {_code(heterogeneous)!r}: {_message(heterogeneous)!r}"
    )
    assert heterogeneous.response["Error"]["Message"] == "Cannot find parameter: v", (
        f"the refusal must name the unbound placeholder, exactly as ExecuteStatement's own "
        f"unbound-placeholder refusal does; got {_message(heterogeneous)!r}"
    )
    assert values() == ["a", "b", "c", "c", "z"], (
        f"the first set's row ('e') must not survive either: the batch is all-or-nothing, so an "
        f"unbound placeholder in the SECOND set still discards the first; table holds "
        f"{values()!r}"
    )

    # --- (6) Second positive control, after the refusal: batching still works, so (5) is about
    # the unbound placeholder specifically and not a poisoned session.
    recovered = data.batch_execute_statement(
        resourceArn=resource_arn, secretArn=secret_arn, database=_DB,
        sql=f"INSERT INTO {_TABLE} (v) VALUES (:v)",
        parameterSets=[[{"name": "v", "value": {"stringValue": "d"}}]],
    )
    assert recovered["updateResults"] == [{"generatedFields": []}], (
        f"a batch after the refusal must still apply cleanly; got {recovered['updateResults']!r}"
    )
    assert values() == ["a", "b", "c", "c", "z", "d"], (
        f"the recovery batch must add exactly its own row; table holds {values()!r}"
    )


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "net:private", "plane:data")
def run(ctx) -> None:
    """An empty parameter set and an entirely empty parameterSets list both run the statement
    once, never zero; a set that leaves a placeholder unbound refuses the whole batch and
    discards every set's row, including one bound correctly.

    Reference: https://docs.aws.amazon.com/rdsdataservice/latest/APIReference/API_BatchExecuteStatement.html
    """
    rds = ctx.client("rds")
    data = ctx.client("rds-data")
    created: dict[str, str] = {}
    # Teardown runs inline: deleting an RDS member and cluster takes minutes, longer than the
    # runner's cleanup budget. The cleanups registered at creation are the backstop.
    try:
        resource_arn, secret_arn = _provision_data_api_cluster(ctx, rds, data, created)
        _grade(data, resource_arn, secret_arn)
    finally:
        _teardown(ctx, rds, created)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
