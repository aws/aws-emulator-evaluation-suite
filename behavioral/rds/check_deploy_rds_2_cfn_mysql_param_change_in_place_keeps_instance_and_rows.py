"""deploy-rds-2-cfn-mysql-param-change-in-place-keeps-instance-and-rows."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-rds-2-cfn-mysql-param-change-in-place-keeps-instance-and-rows"
GROUP = "deploy-sql-and-replace"
SERVICES = ["rds"]

_ADMIN_USER = "s2radmin"
_DB_PORT = 3306
_LOCK_WAIT = 120
_LOCK_WAIT_NEW = 240


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:deploy",
      "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A change set editing only the DBParameterGroup is an in-place Modify with Replacement False;
    executing it keeps the Ref, DbiResourceId, endpoint and an earlier row, and a new MySQL session
    reports the new @@innodb_lock_wait_timeout without a reboot."""
    import pymysql

    rds = ctx.client("rds")
    cfn = ctx.client("cloudformation")
    sm = ctx.client("secretsmanager")

    eng = rds.describe_db_engine_versions(Engine="mysql", DefaultOnly=True)["DBEngineVersions"]
    assert eng, "describe_db_engine_versions(mysql, DefaultOnly) returned no default version"
    engine_version = eng[0]["EngineVersion"]
    family = eng[0]["DBParameterGroupFamily"]
    net = ctx.network()
    instance_class, azs = _orderable_class_and_azs(rds, set(net.private_subnets), engine_version)

    stack_name = ctx.unique_name("sim2real-rds2-ip-")
    secret_name = f"{stack_name}-admin"
    template = _template(secret_name, net.vpc_id, [net.private_subnets[az] for az in azs],
                         ctx.runner_security_group(), family, instance_class, engine_version)

    # LIFO: runs after the stack delete, so no sim2real-* secret lingers in a recovery window.
    ctx.on_cleanup(lambda: _force_delete_secret(sm, secret_name))
    cfn.create_stack(
        StackName=stack_name,
        TemplateBody=json.dumps(template),
        Parameters=[{"ParameterKey": "LockWait", "ParameterValue": str(_LOCK_WAIT)}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack_name))
    _wait_stack(cfn, stack_name, "CREATE_COMPLETE", timeout_s=_budget_s(ctx, 2400), ctx=ctx)
    out_a = _outputs(cfn, stack_name)
    password = json.loads(sm.get_secret_value(SecretId=secret_name)["SecretString"])["password"]
    host = out_a["EndpointAddress"]
    host_dial, port_dial = ctx.endpoint_host(host, int(out_a["EndpointPort"]))

    conn = _connect_with_retry(pymysql, host_dial, password, "appa", budget_s=_budget_s(ctx, 420), port=port_dial, ctx=ctx)
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT @@innodb_lock_wait_timeout")
            before = int(cur.fetchone()[0])
            cur.execute("CREATE TABLE sim2real_rows (id INT PRIMARY KEY, val VARCHAR(64))")
            cur.execute("INSERT INTO sim2real_rows (id, val) VALUES (7, 'survives-update')")
        conn.commit()
    finally:
        conn.close()
    assert before == _LOCK_WAIT, f"@@innodb_lock_wait_timeout was {before!r}, template set {_LOCK_WAIT}"

    cs_name = "sim2real-lockwait-240"
    cfn.create_change_set(
        StackName=stack_name, ChangeSetName=cs_name, ChangeSetType="UPDATE",
        UsePreviousTemplate=True,
        Parameters=[{"ParameterKey": "LockWait", "ParameterValue": str(_LOCK_WAIT_NEW)}],
    )
    _wait_change_set(cfn, stack_name, cs_name, timeout_s=_budget_s(ctx, 300), ctx=ctx)
    by_id = {c["LogicalResourceId"]: c for c in _change_set_changes(cfn, stack_name, cs_name)}
    assert "DBInstance" not in by_id, (
        f"a parameter-value edit should not touch DBInstance; change set lists {by_id.get('DBInstance')!r}"
    )
    assert "DbParams" in by_id, f"change set did not list DbParams; it lists {sorted(by_id)!r}"
    assert by_id["DbParams"]["Action"] == "Modify", f"DbParams Action was {by_id['DbParams']['Action']!r}"
    assert by_id["DbParams"]["Replacement"] == "False", (
        f"DbParams Replacement was {by_id['DbParams']['Replacement']!r}, expected 'False'"
    )

    cfn.execute_change_set(StackName=stack_name, ChangeSetName=cs_name)
    _wait_stack(cfn, stack_name, "UPDATE_COMPLETE", timeout_s=_budget_s(ctx, 900), ctx=ctx)
    out_b = _outputs(cfn, stack_name)
    assert out_b["DBInstanceIdentifier"] == out_a["DBInstanceIdentifier"], (
        f"in-place update changed Ref {out_a['DBInstanceIdentifier']!r} -> {out_b['DBInstanceIdentifier']!r}"
    )
    assert out_b["DbiResourceId"] == out_a["DbiResourceId"], (
        f"in-place update changed DbiResourceId {out_a['DbiResourceId']!r} -> {out_b['DbiResourceId']!r}"
    )
    assert out_b["EndpointAddress"] == host, f"Endpoint.Address moved to {out_b['EndpointAddress']!r}"

    # A dynamic parameter reaches the engine asynchronously after the API accepts it: poll new
    # sessions for the observable value, bounded.
    deadline = time.monotonic() + _budget_s(ctx, 600)
    seen = []
    while True:
        conn = _connect_with_retry(pymysql, host_dial, password, "appa", budget_s=_budget_s(ctx, 120), port=port_dial, ctx=ctx)
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT @@innodb_lock_wait_timeout")
                now = int(cur.fetchone()[0])
                cur.execute("SELECT id, val FROM sim2real_rows ORDER BY id")
                rows = [tuple(r) for r in cur.fetchall()]
        finally:
            conn.close()
        seen.append(now)
        if now == _LOCK_WAIT_NEW or time.monotonic() >= deadline:
            break
        time.sleep(2)
    if now != _LOCK_WAIT_NEW and _budget_spent(ctx):
        raise TimeoutError(
            f"@@innodb_lock_wait_timeout reaching {_LOCK_WAIT_NEW}: the run budget ended first; not graded")
    assert now == _LOCK_WAIT_NEW, (
        f"@@innodb_lock_wait_timeout never reached {_LOCK_WAIT_NEW} after UPDATE_COMPLETE; saw {seen!r}"
    )
    assert rows == [(7, "survives-update")], f"row written before the update read back as {rows!r}"
    # ParameterApplyStatus moves 'applying' -> 'in-sync' asynchronously: poll it, bounded.
    deadline = time.monotonic() + _budget_s(ctx, 300)
    while True:
        st = rds.describe_db_instances(DBInstanceIdentifier=out_b["DBInstanceIdentifier"])["DBInstances"][0]
        groups = [(g["DBParameterGroupName"], g["ParameterApplyStatus"]) for g in st["DBParameterGroups"]]
        if (len(groups) == 1 and groups[0][1] == "in-sync") or time.monotonic() >= deadline:
            break
        time.sleep(2)
    if not (len(groups) == 1 and groups[0][1] == "in-sync") and _budget_spent(ctx):
        raise TimeoutError("ParameterApplyStatus in-sync: the run budget ended first; not graded")
    assert len(groups) == 1 and groups[0][1] == "in-sync", f"DBParameterGroups after update: {groups!r}"


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _template(secret_name, vpc_id, subnet_ids, runner_sg, family, instance_class, engine_version) -> dict:
    """A 3306 SG admitting only the in-VPC runner, a DB subnet group over the shared network's
    private subnets, a generated secret, a parameter group and the instance."""
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"LockWait": {"Type": "String"}},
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
            "AdminSecret": {
                "Type": "AWS::SecretsManager::Secret",
                "Properties": {
                    "Name": secret_name,
                    "Description": "sim2real rds2 admin credential",
                    "GenerateSecretString": {
                        "SecretStringTemplate": json.dumps({"username": _ADMIN_USER}),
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
                    "Description": "sim2real rds2 in-place innodb_lock_wait_timeout",
                    "Family": family,
                    "Parameters": {"innodb_lock_wait_timeout": {"Ref": "LockWait"}},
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
                    "DBName": "appa",
                    "MasterUsername": {"Fn::Sub": "{{resolve:secretsmanager:${AdminSecret}:SecretString:username}}"},
                    "MasterUserPassword": {"Fn::Sub": "{{resolve:secretsmanager:${AdminSecret}:SecretString:password}}"},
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
            return pymysql.connect(host=host, port=port, user=_ADMIN_USER, password=password,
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
