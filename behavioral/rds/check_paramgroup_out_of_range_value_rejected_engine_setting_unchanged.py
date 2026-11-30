"""paramgroup-out-of-range-value-rejected-engine-setting-unchanged."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "paramgroup-out-of-range-value-rejected-engine-setting-unchanged"
GROUP = "parameter_groups"
SERVICES = ["rds"]

_DB = "simparitydb"
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)
_CLASS = "db.t3.micro"
_PORT = 5432

#: A dynamic, unitless integer GUC whose declared domain has a hard lower bound, so
#: ``pg_settings.setting`` is directly comparable to the value handed to
#: ModifyDBParameterGroup and the out-of-range write needs no unit reasoning.
_PARAM = "from_collapse_limit"
_APPLIED_VALUE = "23"
_SECOND_VALUE = "37"
#: Below the declared AllowedValues minimum; asserted in run() so a moved domain fails loudly.
_OUT_OF_RANGE = "0"

_MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]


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


def _retry_delete(fn, *, timeout_s=900, interval_s=2):
    """Teardown of a resource another deleting resource still references; a not-found (or a
    gateway already detached) is done, anything else is retried and raises at the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code.endswith(("NotFound", "NotFoundFault")) or code == "Gateway.NotAttached":
                return
            if time.monotonic() >= deadline:
                raise RuntimeError(f"resource was not deleted: {exc!r}") from exc
            time.sleep(interval_s)


def _error_detail(fn):
    """The AWS error (code, message) raised by fn().

    Raises when the call unexpectedly succeeds, so an acceptance never reads as a code mismatch.
    """
    try:
        fn()
    except ClientError as exc:
        error = exc.response.get("Error", {})
        return error.get("Code"), error.get("Message")
    raise AssertionError(
        "the call that must be rejected succeeded instead -- the target accepted a parameter "
        "value outside the domain it publishes in AllowedValues"
    )


def _instance(rds, inst_id):
    """DescribeDBInstances for one id, or None when it no longer exists."""
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
            return None
        raise


def _wait_instance_available(rds, inst_id, *, timeout_s=1800, ctx=None):
    """Poll a DB instance to 'available' and return its describe payload."""
    inst = _poll(
        lambda: _instance(rds, inst_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available",
        timeout_s=timeout_s,
    )
    if (inst is None or inst.get("DBInstanceStatus") != "available") and ctx is not None and _budget_spent(ctx):
        raise TimeoutError(f"DB instance {inst_id} available: the run budget ended first; not graded")
    assert inst is not None, f"DB instance {inst_id} vanished while waiting for 'available'"
    assert inst["DBInstanceStatus"] == "available", (
        f"DB instance {inst_id} did not reach 'available' within {timeout_s:.0f}s; "
        f"last status {inst['DBInstanceStatus']!r}"
    )
    return inst


def _delete_instance(rds, inst_id, *, wait_s=1200):
    """Delete an instance with no final snapshot, waiting until it is gone so the parameter
    group and security group it references can be released."""
    try:
        rds.delete_db_instance(
            DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
        )
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "DBInstanceNotFound":
            raise
    last = _poll(lambda: _instance(rds, inst_id), lambda i: i is None, timeout_s=wait_s, interval_s=2)
    if last is not None:
        raise RuntimeError(
            f"db instance {inst_id} was not deleted: still {last.get('DBInstanceStatus')!r} after {wait_s}s")


def _orderable_azs(rds, version):
    """The AZs in this region that can actually run *_CLASS* on this engine version."""
    azs = set()
    for page in rds.get_paginator("describe_orderable_db_instance_options").paginate(
        Engine="postgres", EngineVersion=version, DBInstanceClass=_CLASS
    ):
        for opt in page.get("OrderableDBInstanceOptions", []):
            azs.update(a["Name"] for a in opt.get("AvailabilityZones", []))
    assert len(azs) >= 2, (
        f"region cannot place {_CLASS} on postgres {version} in two AZs; offerings were "
        f"{sorted(azs)!r} -- a DB subnet group needs at least two"
    )
    return sorted(azs)


def _network(ctx, rds, version):
    """The shared network's private subnets in >= 2 AZs that can run _CLASS, plus a security
    group admitting only the in-VPC runner."""
    ec2 = ctx.client("ec2")
    usable = _orderable_azs(rds, version)
    net = ctx.network()
    vpc_id = net.vpc_id
    subnet_ids = sorted(sid for az, sid in net.private_subnets.items() if az in usable)[:3]
    assert len(subnet_ids) >= 2, (
        f"the shared network has private subnets in fewer than 2 zones offering {_CLASS}: "
        f"{sorted(net.private_subnets)!r} vs {usable!r}"
    )

    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real RDS parameter-group data-plane connectivity",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _MANAGED_TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: _delete_net(ec2, "delete_security_group", GroupId=sg_id)))
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(_PORT)],
    )

    sng = ctx.unique_name("sim2real-behav-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=sng,
        DBSubnetGroupDescription="sim2real RDS parameter-group behavioral check",
        SubnetIds=subnet_ids,
        Tags=_MANAGED_TAGS,
    )
    ctx.on_cleanup(lambda: _retry_delete(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=sng)))
    return sg_id, sng


def _postgres_default(rds):
    """The default postgres engine version and its parameter-group family."""
    versions = rds.describe_db_engine_versions(Engine="postgres", DefaultOnly=True).get(
        "DBEngineVersions", []
    )
    assert versions, "no postgres engine version is orderable in this region"
    return versions[0]["EngineVersion"], versions[0]["DBParameterGroupFamily"]


def _group_params(rds, pg_name, *, source=None):
    """DescribeDBParameters for a group, fully paginated, keyed by parameter name."""
    kwargs = {"DBParameterGroupName": pg_name}
    if source is not None:
        kwargs["Source"] = source
    return {
        p["ParameterName"]: p
        for page in rds.get_paginator("describe_db_parameters").paginate(**kwargs)
        for p in page.get("Parameters", [])
    }


def _apply_status(rds, inst_id, pg_name):
    """ParameterApplyStatus for pg_name as reported on the instance."""
    inst = _instance(rds, inst_id)
    if inst is None:
        return None
    for pg in inst.get("DBParameterGroups", []):
        if pg.get("DBParameterGroupName") == pg_name:
            return pg.get("ParameterApplyStatus")
    return None


def _sql_connect(host, port, dbname):
    """Open a real postgres connection. A missing psycopg raises ImportError."""
    import psycopg
    conn = psycopg.connect(
        host=host, port=int(port), user=_USER, password=_PASS, dbname=dbname, connect_timeout=30,
        cursor_factory=psycopg.ClientCursor,
    )
    conn.autocommit = True
    return conn


def _setting(host, port, name, *, budget_s=420, ctx=None):
    """The engine's live value for a GUC, read over the native postgres protocol.

    ``pg_settings.setting`` rather than ``current_setting()`` so an integer GUC comes back in base
    units with no suffix, and on a fresh connection each time so nothing is read out of a session
    that predates the parameter change.
    """
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            conn = _sql_connect(host, port, _DB)
        except AssertionError:
            raise
        except Exception as exc:  # noqa: BLE001 - endpoint/SG warm-up, retried below
            last = exc
            if time.monotonic() >= deadline:
                if ctx is not None and _budget_spent(ctx):
                    raise TimeoutError(f"SQL connection to {host}:{port}: the run budget ended first; not graded") from last
                raise AssertionError(
                    f"could not open a SQL connection to postgres at {host}:{port} within "
                    f"{budget_s:.0f}s: {last!r}"
                ) from last
            time.sleep(2)
            continue
        try:
            cur = conn.cursor()
            try:
                cur.execute("SELECT setting FROM pg_settings WHERE name = %s", (name,))
                rows = cur.fetchall()
            finally:
                cur.close()
        finally:
            conn.close()
        assert rows, f"the engine does not expose a GUC named {name!r} in pg_settings"
        return str(rows[0][0])


def _setting_row(host, port, name):
    """(setting, boot_val, source) for a GUC: what the engine is running, the value compiled into
    postgres itself, and where the running value came from."""
    conn = _sql_connect(host, port, _DB)
    try:
        cur = conn.cursor()
        try:
            cur.execute(
                "SELECT setting, boot_val, source FROM pg_settings WHERE name = %s", (name,)
            )
            rows = cur.fetchall()
        finally:
            cur.close()
    finally:
        conn.close()
    assert rows, f"the engine does not expose a GUC named {name!r} in pg_settings"
    return tuple(str(v) for v in rows[0])



@tags(
    "axis:rejection",
    "cap:c3",
    "cap:c4",
    "concern:data-plane",
    "concern:negative-classes",
    "concern:representation",
    "dp:native",
    "net:private", "plane:data",
)
def run(ctx) -> None:
    """A parameter value below its AllowedValues minimum is refused with InvalidParameterValue and
    reaches neither the stored group nor postgres (pg_settings shows the in-domain value, not
    boot_val); an in-domain write after the refusal still reaches the engine.
    """
    rds = ctx.client("rds")
    version, family = _postgres_default(rds)

    pg_name = ctx.unique_name("sim2real-behav-pg-")
    rds.create_db_parameter_group(
        DBParameterGroupName=pg_name,
        DBParameterGroupFamily=family,
        Description="sim2real out-of-range parameter rejection",
        Tags=_MANAGED_TAGS,
    )
    ctx.on_cleanup(lambda: _retry_delete(lambda: rds.delete_db_parameter_group(DBParameterGroupName=pg_name)))

    # The target must itself publish _OUT_OF_RANGE as outside the parameter's domain, and the
    # parameter must be dynamic, or the negative is about something other than range validation.
    defaults = _group_params(rds, pg_name)
    declared = defaults.get(_PARAM, {})
    assert declared.get("ApplyType") == "dynamic", (
        f"{_PARAM} must be ApplyType 'dynamic' in family {family}; got {declared.get('ApplyType')!r}"
    )
    allowed = declared.get("AllowedValues")
    assert allowed and "-" in allowed, (
        f"{_PARAM} must publish a numeric AllowedValues range in family {family}; got {allowed!r}"
    )
    low = int(allowed.split("-", 1)[0])
    assert int(_OUT_OF_RANGE) < low, (
        f"{_OUT_OF_RANGE} is not below the declared minimum of {_PARAM} (AllowedValues={allowed!r});"
        f" this check would exercise an in-domain value and prove nothing"
    )
    assert low <= int(_APPLIED_VALUE) and low <= int(_SECOND_VALUE), (
        f"both in-domain values must sit inside AllowedValues={allowed!r} for {_PARAM}"
    )
    rds.modify_db_parameter_group(
        DBParameterGroupName=pg_name,
        Parameters=[
            {"ParameterName": _PARAM, "ParameterValue": _APPLIED_VALUE, "ApplyMethod": "immediate"}
        ],
    )
    stored = _group_params(rds, pg_name, source="user")
    assert stored.get(_PARAM, {}).get("ParameterValue") == _APPLIED_VALUE, (
        f"Source='user' must list the in-domain write {_PARAM}={_APPLIED_VALUE!r}; got "
        f"{stored.get(_PARAM)!r}"
    )

    code, message = _error_detail(
        lambda: rds.modify_db_parameter_group(
            DBParameterGroupName=pg_name,
            Parameters=[
                {"ParameterName": _PARAM, "ParameterValue": _OUT_OF_RANGE, "ApplyMethod": "immediate"}
            ],
        )
    )
    assert code == "InvalidParameterValue", (
        f"a value below the declared minimum of {_PARAM} (AllowedValues={allowed!r}) must be "
        f"refused with InvalidParameterValue; got {code!r}"
    )
    range_message = f"Value: {_OUT_OF_RANGE} is outside of range: {allowed} for parameter: {_PARAM}"
    assert message == range_message, (
        f"the refusal must name the value, the declared range and the parameter; expected "
        f"{range_message!r}, got {message!r}"
    )

    after = _group_params(rds, pg_name, source="user")
    assert after.get(_PARAM, {}).get("ParameterValue") == _APPLIED_VALUE, (
        f"the refused write must leave the stored parameter at {_APPLIED_VALUE!r}; "
        f"Source='user' reports {after.get(_PARAM)!r}"
    )

    sg_id, sng = _network(ctx, rds, version)
    inst_id = ctx.unique_name("sim2real-behav-inst-")
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id,
        Engine="postgres",
        EngineVersion=version,
        DBInstanceClass=_CLASS,
        AllocatedStorage=20,
        MasterUsername=_USER,
        MasterUserPassword=_PASS,
        DBName=_DB,
        DBParameterGroupName=pg_name,
        DBSubnetGroupName=sng,
        VpcSecurityGroupIds=[sg_id],
        BackupRetentionPeriod=0,
        PubliclyAccessible=False,
        DeletionProtection=False,
        Tags=_MANAGED_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))

    inst = _wait_instance_available(rds, inst_id, timeout_s=_budget_s(ctx, 1800), ctx=ctx)
    host, port = inst["Endpoint"]["Address"], inst["Endpoint"]["Port"]
    host_dial, port_dial = ctx.endpoint_host(host, int(port))

    live = _poll(
        lambda: _setting(host_dial, port_dial, _PARAM, budget_s=_budget_s(ctx, 420), ctx=ctx),
        lambda v: v == _APPLIED_VALUE,
        timeout_s=_budget_s(ctx, 600),
        interval_s=2,
    )
    if live != _APPLIED_VALUE and _budget_spent(ctx):
        raise TimeoutError(f"{_PARAM} reading {_APPLIED_VALUE!r}: the run budget ended first; not graded")
    assert live == _APPLIED_VALUE, (
        f"the in-domain value must reach the engine through the attached group; {_PARAM} reads "
        f"{live!r} (wanted {_APPLIED_VALUE!r})"
    )

    # boot_val and source distinguish "the group set this" from postgres's compiled-in default.
    setting, boot_val, source = _setting_row(host_dial, port_dial, _PARAM)
    assert setting == _APPLIED_VALUE, (
        f"{_PARAM} must read {_APPLIED_VALUE!r} in pg_settings; got {setting!r} (refused value was "
        f"{_OUT_OF_RANGE!r})"
    )
    assert boot_val != _APPLIED_VALUE, (
        f"test precondition: postgres's compiled-in default for {_PARAM} is {boot_val!r}, the same "
        f"value this check applies, so a running engine that ignored the group entirely would be "
        f"indistinguishable from one that honoured it"
    )
    assert source != "default", (
        f"{_PARAM} reads {setting!r} but pg_settings.source is {source!r}: the engine is running "
        f"its own default, so the parameter group's value never reached it"
    )

    status = _poll(
        lambda: _apply_status(rds, inst_id, pg_name),
        lambda v: v == "in-sync",
        timeout_s=_budget_s(ctx, 30),
        interval_s=1,
    )
    if status != "in-sync" and _budget_spent(ctx):
        raise TimeoutError(f"{inst_id} ParameterApplyStatus in-sync: the run budget ended first; not graded")
    assert status == "in-sync", (
        f"a group whose only refused write was rejected must not leave the instance's "
        f"ParameterApplyStatus off 'in-sync'; got {status!r}"
    )

    rds.modify_db_parameter_group(
        DBParameterGroupName=pg_name,
        Parameters=[
            {"ParameterName": _PARAM, "ParameterValue": _SECOND_VALUE, "ApplyMethod": "immediate"}
        ],
    )
    recovered = _poll(
        lambda: _setting(host_dial, port_dial, _PARAM, budget_s=_budget_s(ctx, 420), ctx=ctx),
        lambda v: v == _SECOND_VALUE,
        timeout_s=_budget_s(ctx, 600),
        interval_s=2,
    )
    if recovered != _SECOND_VALUE and _budget_spent(ctx):
        raise TimeoutError(f"{_PARAM} reading {_SECOND_VALUE!r}: the run budget ended first; not graded")
    assert recovered == _SECOND_VALUE, (
        f"after a refused write, an in-domain value must still reach the engine; {_PARAM} reads "
        f"{recovered!r} (wanted {_SECOND_VALUE!r})"
    )


# Resources in a VPC delete asynchronously and leave AWS-managed ENIs behind for a while, so an
# immediate DeleteSubnet/DeleteSecurityGroup/DeleteVpc fails with DependencyViolation. Teardown
# waits (bounded, shared across one check's network deletes) for the ENIs, retries
# DependencyViolation, and finally raises naming the ENIs still attached.
_NET_TEARDOWN_S = 1260.0
_NET_ENI_FILTER = {"VpcId": "vpc-id", "SubnetId": "subnet-id", "GroupId": "group-id"}
_NET_DEADLINES: dict = {}


def _delete_net(client, op, **ident):
    import time as _time

    from botocore.exceptions import ClientError as _ClientError

    held = _NET_DEADLINES.get(id(client))
    if held is None or held[0] is not client:
        held = _NET_DEADLINES[id(client)] = (client, _time.monotonic() + _NET_TEARDOWN_S)
    deadline = held[1]
    flt = [{"Name": _NET_ENI_FILTER[k], "Values": [v]} for k, v in ident.items() if k in _NET_ENI_FILTER]
    while _net_enis(client, flt) and _time.monotonic() < deadline:
        _time.sleep(2)
    while True:
        try:
            return getattr(client, op)(**ident)
        except _ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code != "DependencyViolation":
                raise
            if _time.monotonic() >= deadline:
                # Same exception type and code, so a caller catching ClientError still collects it.
                raise type(exc)(
                    {**exc.response, "Error": {**exc.response.get("Error", {}), "Message": (
                        f"{op}({ident}): DependencyViolation after {_NET_TEARDOWN_S}s; "
                        f"ENIs still attached: {_net_enis(client, flt)}"
                    )}},
                    exc.operation_name,
                ) from exc
        _time.sleep(2)


def _net_enis(client, flt):
    from botocore.exceptions import ClientError as _ClientError

    if not flt:
        return []
    try:
        enis = client.describe_network_interfaces(Filters=flt)["NetworkInterfaces"]
    except _ClientError:
        return []  # a diagnostic only: the delete itself still reports its own failure
    return [f"{e['NetworkInterfaceId']}:{e.get('InterfaceType') or e.get('Description', '')[:40]}" for e in enis]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
