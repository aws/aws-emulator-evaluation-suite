"""deploy-rds-2-cfn-mysql-sql-then-dbname-change-replaces-instance."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-rds-2-cfn-mysql-sql-then-dbname-change-replaces-instance"
GROUP = "deploy-sql-and-replace"
SERVICES = ["rds"]

_MASTER_USER = "s2radmin"
_DB_PORT = 3306
_LOCK_WAIT = 120


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:deploy",
      "concern:negative-classes", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A CloudFormation MySQL DBInstance serves SQL shaped by its template (secret, parameter group,
    DBName), and a DBName change set replaces it with a new, empty instance serving the new database.
    """
    import pymysql

    rds = ctx.client("rds")
    cfn = ctx.client("cloudformation")
    sm = ctx.client("secretsmanager")

    # ---- decidable preconditions, before any create ------------------------------------------
    eng = rds.describe_db_engine_versions(Engine="mysql", DefaultOnly=True)["DBEngineVersions"]
    assert eng, "describe_db_engine_versions(mysql, DefaultOnly) returned no default version"
    engine_version = eng[0]["EngineVersion"]
    family = eng[0]["DBParameterGroupFamily"]
    net = ctx.network()
    instance_class, azs = _orderable_class_and_azs(rds, set(net.private_subnets), engine_version)

    stack_name = ctx.unique_name("sim2real-rds2-cfn-")
    secret_name = f"{stack_name}-master"
    template = _template(secret_name, net.vpc_id, [net.private_subnets[az] for az in azs],
                         ctx.runner_security_group(), family, instance_class, engine_version)

    # LIFO: registered FIRST so it runs LAST, after the stack delete. A stack delete removes the
    # secret with a recovery window (or not at all if the delete fails); force it so no
    # secret lingers in the account's ListSecrets.
    ctx.on_cleanup(lambda: _force_delete_secret(sm, secret_name))

    cfn.create_stack(
        StackName=stack_name,
        TemplateBody=json.dumps(template),
        Parameters=[{"ParameterKey": "DBName", "ParameterValue": "appa"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack_name))
    _wait_stack(cfn, stack_name, "CREATE_COMPLETE", timeout_s=_budget_s(ctx, 2400), ctx=ctx)
    out_a = _outputs(cfn, stack_name)

    # ---- the secret the template generated IS the credential the engine accepts ---------------
    secret = json.loads(sm.get_secret_value(SecretId=secret_name)["SecretString"])
    assert secret.get("username") == _MASTER_USER, (
        f"generated secret username was {secret.get('username')!r}, expected {_MASTER_USER!r}"
    )
    password = secret["password"]
    assert len(password) == 24, f"GenerateSecretString PasswordLength=24 produced {len(password)} chars"

    id_a = out_a["DBInstanceIdentifier"]
    host_a = out_a["EndpointAddress"]
    host_a_dial, port_a_dial = ctx.endpoint_host(host_a, int(out_a["EndpointPort"]))
    desc_a = rds.describe_db_instances(DBInstanceIdentifier=id_a)["DBInstances"][0]
    assert desc_a["DBInstanceStatus"] == "available", (
        f"instance {id_a!r} was {desc_a['DBInstanceStatus']!r} after CREATE_COMPLETE"
    )
    assert desc_a["DbiResourceId"] == out_a["DbiResourceId"], (
        f"GetAtt DbiResourceId {out_a['DbiResourceId']!r} != describe {desc_a['DbiResourceId']!r}"
    )
    assert desc_a["PubliclyAccessible"] is False, f"PubliclyAccessible was {desc_a['PubliclyAccessible']!r}"

    conn = _connect_with_retry(pymysql, host_a_dial, password, "appa", budget_s=_budget_s(ctx, 420), port=port_a_dial, ctx=ctx)
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT @@innodb_lock_wait_timeout, DATABASE(), CURRENT_USER()")
            lock_wait, dbname, who = cur.fetchone()
            assert int(lock_wait) == _LOCK_WAIT, (
                f"@@innodb_lock_wait_timeout was {lock_wait!r}; the template's DBParameterGroup set "
                f"{_LOCK_WAIT} (engine default is 50)"
            )
            assert dbname == "appa", f"DATABASE() was {dbname!r}, template DBName was 'appa'"
            assert str(who).split("@")[0] == _MASTER_USER, f"CURRENT_USER() was {who!r}"
            cur.execute("CREATE TABLE sim2real_rows (id INT PRIMARY KEY, val VARCHAR(64))")
            cur.execute("INSERT INTO sim2real_rows (id, val) VALUES (1, 'before-replace')")
        conn.commit()
    finally:
        conn.close()

    # Read back on a NEW session: the row is durable, not a session-local artefact.
    conn = _connect_with_retry(pymysql, host_a_dial, password, "appa", budget_s=_budget_s(ctx, 120), port=port_a_dial, ctx=ctx)
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT id, val FROM sim2real_rows ORDER BY id")
            rows = [tuple(r) for r in cur.fetchall()]
    finally:
        conn.close()
    assert rows == [(1, "before-replace")], f"read-back on a new session returned {rows!r}"

    # Negative: one wrong byte in the password is refused with ER_ACCESS_DENIED_ERROR (1045) —
    # the positive control is the login immediately above, same host/user/database.
    code = _mysql_error_code(lambda: pymysql.connect(
        host=host_a_dial, port=port_a_dial, user=_MASTER_USER, password=password + "x",
        database="appa", connect_timeout=15))
    assert code == 1045, f"wrong password returned MySQL error {code!r}, expected 1045"

    # ---- change set: DBName appa -> appb is classified as a replacement ------------------------
    cs_name = "sim2real-dbname-appb"
    cfn.create_change_set(
        StackName=stack_name, ChangeSetName=cs_name, ChangeSetType="UPDATE",
        UsePreviousTemplate=True,
        Parameters=[{"ParameterKey": "DBName", "ParameterValue": "appb"}],
    )
    _wait_change_set(cfn, stack_name, cs_name, timeout_s=_budget_s(ctx, 300), ctx=ctx)
    changes = _change_set_changes(cfn, stack_name, cs_name)
    by_id = {c["LogicalResourceId"]: c for c in changes}
    assert set(by_id) == {"DBInstance"}, (
        f"changing only DBName should touch only DBInstance; change set lists {sorted(by_id)!r}"
    )
    rc = by_id["DBInstance"]
    assert rc["Action"] == "Modify", f"DBInstance change Action was {rc['Action']!r}"
    assert rc["Replacement"] == "True", f"DBInstance Replacement was {rc['Replacement']!r}, expected 'True'"
    # Nothing has happened yet: a change set is a plan, the live instance is untouched.
    still = rds.describe_db_instances(DBInstanceIdentifier=id_a)["DBInstances"][0]
    assert still["DBName"] == "appa", f"before execute, live DBName was {still.get('DBName')!r}"

    cfn.execute_change_set(StackName=stack_name, ChangeSetName=cs_name)
    _wait_stack(cfn, stack_name, "UPDATE_COMPLETE", timeout_s=_budget_s(ctx, 2400), ctx=ctx)
    out_b = _outputs(cfn, stack_name)

    id_b = out_b["DBInstanceIdentifier"]
    host_b = out_b["EndpointAddress"]
    assert id_b != id_a, f"replacement kept the same Ref {id_a!r}"
    assert out_b["DbiResourceId"] != out_a["DbiResourceId"], (
        f"replacement kept the same DbiResourceId {out_a['DbiResourceId']!r}"
    )
    assert host_b != host_a, f"replacement kept the same Endpoint.Address {host_a!r}"
    host_b_dial, port_b_dial = ctx.endpoint_host(host_b, int(out_b["EndpointPort"]))
    desc_b = rds.describe_db_instances(DBInstanceIdentifier=id_b)["DBInstances"][0]
    assert desc_b["DBName"] == "appb", f"new instance DBName was {desc_b.get('DBName')!r}"
    assert desc_b["DbiResourceId"] == out_b["DbiResourceId"], (
        f"GetAtt DbiResourceId {out_b['DbiResourceId']!r} != describe {desc_b['DbiResourceId']!r}"
    )

    gone, gone_message = _wait_instance_gone(rds, id_a, timeout_s=_budget_s(ctx, 900))
    if gone.startswith("still present") and _budget_spent(ctx):
        raise TimeoutError(f"old instance {id_a!r} gone: the run budget ended first; not graded")
    assert gone == "DBInstanceNotFound", (
        f"old identifier {id_a!r} after replacement returned {gone!r}, expected DBInstanceNotFound"
    )
    assert gone_message == f"DBInstance {id_a} not found.", gone_message

    # ---- the new endpoint serves appb, the parameter group carried over, the data did not -------
    conn = _connect_with_retry(pymysql, host_b_dial, password, "appb", budget_s=_budget_s(ctx, 420), port=port_b_dial, ctx=ctx)
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT @@innodb_lock_wait_timeout, DATABASE()")
            lock_wait_b, dbname_b = cur.fetchone()
            cur.execute(
                "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = 'appb'")
            n_tables = int(cur.fetchone()[0])
            cur.execute(
                "SELECT COUNT(*) FROM information_schema.schemata WHERE schema_name = 'appa'")
            n_appa = int(cur.fetchone()[0])
        no_table = _mysql_error_code(lambda: _select_rows(conn))
    finally:
        conn.close()
    assert dbname_b == "appb", f"DATABASE() on the replacement was {dbname_b!r}, expected 'appb'"
    assert int(lock_wait_b) == _LOCK_WAIT, (
        f"@@innodb_lock_wait_timeout on the replacement was {lock_wait_b!r}, expected {_LOCK_WAIT}"
    )
    assert n_tables == 0, f"replacement's appb holds {n_tables} table(s); a fresh instance holds none"
    assert n_appa == 0, "the old database 'appa' exists on the replacement instance"
    assert no_table == 1146, (
        f"SELECT from sim2real_rows on the replacement returned MySQL error {no_table!r}, "
        f"expected 1146 (no such table)"
    )


def _template(secret_name, vpc_id, subnet_ids, runner_sg, family, instance_class, engine_version) -> dict:
    """A 3306 SG admitting only the in-VPC runner, a DB subnet group over the shared network's
    private subnets, a generated secret, a parameter group and the instance."""
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"DBName": {"Type": "String"}},
        "Resources": {
            "DbSecurityGroup": {
                "Type": "AWS::EC2::SecurityGroup",
                "Properties": {
                    "GroupDescription": "sim2real rds2 mysql 3306 ingress",
                    "VpcId": vpc_id,
                    "SecurityGroupIngress": [
                        {"IpProtocol": "tcp", "FromPort": _DB_PORT, "ToPort": _DB_PORT,
                         "SourceSecurityGroupId": runner_sg}
                    ],
                    "Tags": [{"Key": "sim2real", "Value": CHECK}],
                },
            },
            "DbSubnetGroup": {
                "Type": "AWS::RDS::DBSubnetGroup",
                "Properties": {"DBSubnetGroupDescription": "sim2real rds2 private subnets",
                               "SubnetIds": list(subnet_ids)},
            },
            "MasterSecret": {
                "Type": "AWS::SecretsManager::Secret",
                "Properties": {
                    "Name": secret_name,
                    "Description": "sim2real rds2 master credential",
                    "GenerateSecretString": {
                        "SecretStringTemplate": json.dumps({"username": _MASTER_USER}),
                        "GenerateStringKey": "password",
                        "PasswordLength": 24,
                        "ExcludePunctuation": True,
                    },
                    "Tags": [{"Key": "sim2real", "Value": CHECK}],
                },
            },
            "DbParams": {
                "Type": "AWS::RDS::DBParameterGroup",
                "Properties": {
                    "Description": "sim2real rds2 innodb_lock_wait_timeout",
                    "Family": family,
                    "Parameters": {"innodb_lock_wait_timeout": str(_LOCK_WAIT)},
                },
            },
            "DBInstance": {
                "Type": "AWS::RDS::DBInstance",
                # Both default to Snapshot for this type: without these a replacement and the
                # final delete would each leave a manual snapshot in the account.
                "DeletionPolicy": "Delete",
                "UpdateReplacePolicy": "Delete",
                "Properties": {
                    "Engine": "mysql",
                    "EngineVersion": engine_version,
                    "DBInstanceClass": instance_class,
                    "AllocatedStorage": "20",
                    "StorageType": "gp2",
                    "DBName": {"Ref": "DBName"},
                    "MasterUsername": {"Fn::Sub": "{{resolve:secretsmanager:${MasterSecret}:SecretString:username}}"},
                    "MasterUserPassword": {"Fn::Sub": "{{resolve:secretsmanager:${MasterSecret}:SecretString:password}}"},
                    "DBParameterGroupName": {"Ref": "DbParams"},
                    "DBSubnetGroupName": {"Ref": "DbSubnetGroup"},
                    "VPCSecurityGroups": [{"Fn::GetAtt": ["DbSecurityGroup", "GroupId"]}],
                    "PubliclyAccessible": False,
                    "BackupRetentionPeriod": 0,
                    "DeleteAutomatedBackups": True,
                    "MultiAZ": False,
                    "Tags": [{"Key": "sim2real", "Value": CHECK}],
                },
            },
        },
        "Outputs": {
            "DBInstanceIdentifier": {"Value": {"Ref": "DBInstance"}},
            "DbiResourceId": {"Value": {"Fn::GetAtt": ["DBInstance", "DbiResourceId"]}},
            "EndpointAddress": {"Value": {"Fn::GetAtt": ["DBInstance", "Endpoint.Address"]}},
            "EndpointPort": {"Value": {"Fn::GetAtt": ["DBInstance", "Endpoint.Port"]}},
        },
    }


def _orderable_class_and_azs(rds, usable_zones, engine_version):
    """First burstable class orderable for this mysql version in a VPC, and two of
    ``usable_zones`` (the private subnets' zones) that offer it — derived, never a literal zone name."""
    for cls in ("db.t3.micro", "db.t4g.micro", "db.t3.small"):
        offered = set()
        paginator = rds.get_paginator("describe_orderable_db_instance_options")
        for page in paginator.paginate(Engine="mysql", EngineVersion=engine_version,
                                       DBInstanceClass=cls, Vpc=True):
            for opt in page["OrderableDBInstanceOptions"]:
                if opt.get("StorageType") == "gp2":
                    offered |= {a["Name"] for a in opt.get("AvailabilityZones", [])}
        azs = sorted(offered & usable_zones)
        if len(azs) >= 2:
            return cls, azs[:2]
    raise AssertionError(
        f"no burstable class orderable for mysql {engine_version} in two available AZs "
        f"(private subnet zones {sorted(usable_zones)!r})")


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _wait_stack(cfn, stack_name, want, timeout_s, *, ctx):
    deadline = time.monotonic() + timeout_s
    while True:
        st = cfn.describe_stacks(StackName=stack_name)["Stacks"][0]["StackStatus"]
        if st == want:
            return
        if st.endswith("_FAILED") or "ROLLBACK" in st or st == "DELETE_COMPLETE":
            reasons = [
                f"{e['LogicalResourceId']}: {e.get('ResourceStatusReason', '')}"
                for e in cfn.describe_stack_events(StackName=stack_name)["StackEvents"][:40]
                if "FAILED" in e.get("ResourceStatus", "")
            ]
            raise AssertionError(f"stack {stack_name} reached {st!r} waiting for {want!r}: {reasons!r}")
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"stack {stack_name} {want!r}: the run budget ended first; not graded")
            raise AssertionError(f"stack {stack_name} still {st!r} after {timeout_s}s waiting for {want!r}")
        time.sleep(2)


def _wait_change_set(cfn, stack_name, cs_name, timeout_s, *, ctx):
    deadline = time.monotonic() + timeout_s
    while True:
        d = cfn.describe_change_set(StackName=stack_name, ChangeSetName=cs_name)
        if d["Status"] == "CREATE_COMPLETE":
            return
        if d["Status"] == "FAILED":
            raise AssertionError(f"change set {cs_name} FAILED: {d.get('StatusReason')!r}")
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"change set {cs_name} CREATE_COMPLETE: the run budget ended first; not graded")
            raise AssertionError(f"change set {cs_name} still {d['Status']!r} after {timeout_s}s")
        time.sleep(1)


def _change_set_changes(cfn, stack_name, cs_name):
    changes, token = [], None
    while True:
        kw = {"StackName": stack_name, "ChangeSetName": cs_name}
        if token:
            kw["NextToken"] = token
        d = cfn.describe_change_set(**kw)
        changes += [c["ResourceChange"] for c in d.get("Changes", []) if c.get("Type") == "Resource"]
        token = d.get("NextToken")
        if not token:
            return changes


def _outputs(cfn, stack_name):
    st = cfn.describe_stacks(StackName=stack_name)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in st.get("Outputs", [])}


def _connect_with_retry(pymysql, host, password, database, budget_s, port=_DB_PORT, *, ctx):
    """Connect as the admin user, retrying only while the endpoint warms up (DNS / listener /
    security group). An authentication refusal is never retried: it is the answer."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            return pymysql.connect(host=host, port=port, user=_MASTER_USER, password=password,
                                   database=database, connect_timeout=15, read_timeout=60)
        except pymysql.err.OperationalError as exc:
            if exc.args and exc.args[0] == 1045:
                raise AssertionError(
                    f"the generated secret's password was refused by {host}: {exc!r}") from exc
            last = exc
        except OSError as exc:
            last = exc
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(
                    f"MySQL session to {host}:{port}/{database}: the run budget ended first; not graded")
            raise AssertionError(
                f"provisioned but unconnectable: no MySQL session to {host}:{port}/{database} "
                f"within {budget_s}s: {last!r}")
        time.sleep(2)


def _mysql_error_code(fn):
    """The MySQL error number fn raised. A call that SUCCEEDS is a failure in its own right and
    raises, rather than returning a sentinel that could be compared to a code."""
    import pymysql

    try:
        result = fn()
    except pymysql.err.MySQLError as exc:
        return exc.args[0] if exc.args else None
    if hasattr(result, "close"):
        result.close()
    raise AssertionError(f"expected a MySQL error, but the call succeeded and returned {result!r}")


def _select_rows(conn):
    with conn.cursor() as cur:
        cur.execute("SELECT id, val FROM sim2real_rows")
        return cur.fetchall()


def _wait_instance_gone(rds, instance_id, timeout_s):
    """Poll until the old instance identifier stops resolving; returns the error (code, message)."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            st = rds.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0]
        except rds.exceptions.ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        if time.monotonic() >= deadline:
            return f"still present: {st['DBInstanceStatus']}", None
        time.sleep(2)


def _delete_stack(cfn, stack_name):
    try:
        cfn.delete_stack(StackName=stack_name)
        deadline = time.monotonic() + 1800
        while time.monotonic() < deadline:
            try:
                st = cfn.describe_stacks(StackName=stack_name)["Stacks"][0]["StackStatus"]
            except cfn.exceptions.ClientError:
                return
            if st == "DELETE_COMPLETE":
                return
            if st == "DELETE_FAILED":
                raise RuntimeError(f"stack {stack_name} DELETE_FAILED")
            time.sleep(2)
        raise RuntimeError(f"stack {stack_name} not deleted within 1800s")
    except Exception as exc:  # noqa: BLE001 - re-raised
        raise RuntimeError(f"stack {stack_name} delete raised {exc!r}") from exc


def _force_delete_secret(sm, secret_name):
    try:
        sm.delete_secret(SecretId=secret_name, ForceDeleteWithoutRecovery=True)
    except sm.exceptions.ResourceNotFoundException:
        return
    except Exception as exc:  # noqa: BLE001
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if teardown_code not in ("ResourceNotFoundException",):
            raise RuntimeError(f"secret {secret_name} force-delete raised {exc!r}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
