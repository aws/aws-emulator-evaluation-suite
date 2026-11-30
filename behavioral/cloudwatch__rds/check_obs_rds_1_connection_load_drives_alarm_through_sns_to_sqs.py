"""obs-rds-1-connection-load-drives-alarm-through-sns-to-sqs."""

from __future__ import annotations

import datetime
import json
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "obs-rds-1-connection-load-drives-alarm-through-sns-to-sqs"
GROUP = "server-side"
SERVICES = ["cloudwatch", "rds"]

_DB = "simparitydb"
_USER = "sim2real"
#: Extra client sessions opened on top of the probe session, so N = _EXTRA + 1 live sessions.
#: Far below any class default for max_connections, far above RDS's own housekeeping sessions.
_EXTRA = 7
_APP_NAME = "sim2real-obs-rds-1"
#: Deliberate hold time with the sessions open. Not a poll: it is the load the alarm is graded on.
#: Two full 60s periods, so at least one period is entirely covered by the open sessions.
_HOLD_S = 150
#: Ceilings, never sleeps: `_poll_until` RAISES when one is exceeded, and a raise is a FAIL.
_METRIC_BUDGET_S = 900
_ALARM_BUDGET_S = 900
_DELIVERY_BUDGET_S = 600
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-xsvc"},
    {"Key": "sim2real", "Value": "obs-rds-1-connection-alarm"},
]
#: Emitted on any failure to reach the postgres wire, so "no data plane at all" is a FAIL.
_DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"


def _poll_until(probe, pred, *, timeout_s, interval_s, description):
    """Poll probe() until pred(value); RAISE on the deadline, never return the last value."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if pred(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{description} was not observed within {timeout_s}s; last saw {last!r}"
            )
        time.sleep(interval_s)


#: Codes a delete returns while a dependency is still being released; retried to the deadline.
_IN_USE_CODES = ("DependencyViolation", "InvalidDBSubnetGroupStateFault", "InvalidDBInstanceState")


def _retry_delete(fn, *tolerated_codes, timeout_s=300, interval_s=2, what=""):
    """Delete something: return on its not-found codes, retry while a dependency still holds it,
    and raise every other error and the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code in tolerated_codes:
                return
            if code not in _IN_USE_CODES:
                raise
            if time.monotonic() >= deadline:
                raise RuntimeError(f"{what or fn!r} not deleted after {timeout_s}s, last error {code!r}") from exc
        time.sleep(interval_s)


def _random_master_password():
    """A fresh admin password per run, never a constant. RDS rejects '/', '@', '"' and space."""
    alphabet = string.ascii_letters + string.digits + "!#$%^&*()-_=+[]{}<>?,.:;"
    return "".join(secrets.choice(alphabet) for _ in range(32))


def _network(ctx, port, azs):
    """A security group admitting only the in-VPC runner and a DB subnet group over the shared
    network's private subnets. `azs` comes from `_orderable_class_and_azs`: an RDS instance class
    is not orderable in every AZ."""
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    net = ctx.network()
    subnet_ids = [net.private_subnets[az] for az in azs if az in net.private_subnets]
    assert len(subnet_ids) >= 2, (
        f"the shared network has private subnets in {sorted(net.private_subnets)!r}; the instance "
        f"class is orderable in {azs!r}, and a DB subnet group needs two of them"
    )
    vpc_id = net.vpc_id

    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-sg-"),
        Description="sim2real RDS data-plane connectivity",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(
        lambda: _retry_delete(
            lambda: _delete_net(ec2, "delete_security_group", GroupId=sg_id),
            "InvalidGroup.NotFound",
            what=f"security group {sg_id}",
        )
    )
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)])

    group_name = ctx.unique_name("sim2real-xsvc-subnets-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=group_name,
        DBSubnetGroupDescription="sim2real RDS data-plane subnets",
        SubnetIds=subnet_ids,
        Tags=_TAGS,
    )
    ctx.on_cleanup(
        lambda: _retry_delete(
            lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group_name),
            "DBSubnetGroupNotFoundFault",
            what=f"db subnet group {group_name}",
        )
    )
    return group_name, sg_id


def _instance(rds, inst_id):
    """DescribeDBInstances for one id, or None when it no longer exists."""
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
            return None
        raise


def _delete_instance(rds, inst_id):
    _retry_delete(
        lambda: rds.delete_db_instance(
            DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
        ),
        "DBInstanceNotFound",
        what=f"db instance {inst_id}",
    )
    try:
        _poll_until(
            lambda: _instance(rds, inst_id),
            lambda i: i is None,
            timeout_s=1800,
            interval_s=20,
            description=f"db instance {inst_id} disappearing so its VPC can be torn down",
        )
    except AssertionError as exc:
        raise RuntimeError(f"{exc}") from exc


def _default_engine_version(rds, engine):
    """The engine's current default version. Derived, never pinned: the default moves."""
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True).get(
        "DBEngineVersions", []
    )
    assert versions, f"no default {engine!r} engine version is orderable in {rds.meta.region_name}"
    return versions[0]


def _orderable_class_and_azs(rds, ec2, engine, version):
    """The smallest orderable instance class for (engine, version) here, and >= 2 AZs offering it.
    An orderable class may list only some AZs (db.t4g.micro: us-west-2c/d), and a subnet pair
    elsewhere fails CreateDBInstance with InvalidVPCNetworkStateFault, so both are chosen together."""
    usable = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "opt-in-status", "Values": ["opt-in-not-required"]},
            ]
        )["AvailabilityZones"]
    }
    class_azs: dict[str, set[str]] = {}
    for page in rds.get_paginator("describe_orderable_db_instance_options").paginate(
        Engine=engine, EngineVersion=version
    ):
        for opt in page.get("OrderableDBInstanceOptions", []):
            zones = {z["Name"] for z in opt.get("AvailabilityZones", [])}
            class_azs.setdefault(opt["DBInstanceClass"], set()).update(zones)
    for want in ("db.t4g.micro", "db.t3.micro", "db.t4g.small", "db.t3.small"):
        offered = sorted(class_azs.get(want, set()) & usable)
        if len(offered) >= 2:
            return want, offered
    raise AssertionError(
        f"no small orderable instance class for {engine} {version} offers >= 2 usable AZs in "
        f"{rds.meta.region_name}; usable={sorted(usable)!r} offered="
        f"{ {k: sorted(v) for k, v in class_azs.items()} !r}"
    )


def _pg_connect(psycopg, host, port, password):
    """Open a real libpq session over the postgres wire, labelled so the ENGINE can count it."""
    conn = psycopg.connect(
        host=host,
        port=int(port),
        user=_USER,
        password=password,
        dbname=_DB,
        connect_timeout=30,
        application_name=_APP_NAME,
        cursor_factory=psycopg.ClientCursor,
    )
    conn.autocommit = True
    return conn


def _pg_connect_with_retry(psycopg, host, port, password, *, budget_s=600):
    """_pg_connect inside a bounded retry: a just-available endpoint refuses briefly. Never a skip
    — a session that never opens is a scored data-plane FAIL."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            return _pg_connect(psycopg, host, port, password)
        except Exception as exc:  # noqa: BLE001 — endpoint/SG warm-up, retried under a deadline
            last = exc
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"{_DATAPLANE_MARKER}: could not open a postgres session at {host}:{port} "
                    f"within {budget_s}s: {last!r}"
                ) from last
            time.sleep(10)


def _sql_rows(conn, statement, params=None):
    cur = conn.cursor()
    try:
        cur.execute(statement, params)
        if cur.description is None:
            return []
        return [tuple(r) for r in cur.fetchall()]
    finally:
        cur.close()


def _close_all(sessions):
    """Close every session in the list (idempotent) and empty it."""
    while sessions:
        sessions.pop().close()


def _datapoints(cw, inst_id, start, end):
    resp = cw.get_metric_statistics(
        Namespace="AWS/RDS",
        MetricName="DatabaseConnections",
        Dimensions=[{"Name": "DBInstanceIdentifier", "Value": inst_id}],
        StartTime=start,
        EndTime=end,
        Period=60,
        Statistics=["Maximum"],
    )
    return sorted(resp.get("Datapoints", []), key=lambda d: d["Timestamp"])


def _alarm(cw, name):
    alarms = cw.describe_alarms(AlarmNames=[name], AlarmTypes=["MetricAlarm"])["MetricAlarms"]
    assert len(alarms) == 1, f"DescribeAlarms for {name!r} returned {len(alarms)} alarms"
    return alarms[0]


def _state_updates(cw, name):
    """Every StateUpdate history item for one alarm, oldest first, HistoryData parsed."""
    items = []
    for page in cw.get_paginator("describe_alarm_history").paginate(
        AlarmName=name, HistoryItemType="StateUpdate", AlarmTypes=["MetricAlarm"]
    ):
        for item in page.get("AlarmHistoryItems", []):
            items.append({**item, "data": json.loads(item["HistoryData"])})
    return sorted(items, key=lambda i: i["Timestamp"])


def _transition(items, old, new, after):
    for item in items:
        data = item["data"]
        if (
            data.get("oldState", {}).get("stateValue") == old
            and data.get("newState", {}).get("stateValue") == new
            and item["Timestamp"] >= after
        ):
            return item
    return None


def _drain(sqs, queue_url, inbox):
    """Receive every currently visible message, parse the SNS envelope, delete it, append."""
    resp = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=10)
    for msg in resp.get("Messages", []):
        envelope = json.loads(msg["Body"])
        inbox.append(envelope)
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
    return inbox


def _alarm_notes(inbox, alarm_name):
    out = []
    for env in inbox:
        try:
            body = json.loads(env.get("Message", ""))
        except (TypeError, ValueError):
            continue
        if isinstance(body, dict) and body.get("AlarmName") == alarm_name:
            out.append((env, body))
    return out


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-metrics.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:metrics",
      "concern:eventing", "concern:e2e", "dp:native", "net:private", "plane:data",
      "timing:real-time")
def run(ctx) -> None:
    """Real postgres connection load must drive an AWS/RDS DatabaseConnections alarm OK -> ALARM -> OK
    (no SetAlarmState), with the ALARM notification arriving via SNS in SQS, while an identical alarm
    on a never-created instance id stays INSUFFICIENT_DATA and delivers nothing.
    """
    rds = ctx.client("rds")
    cw = ctx.client("cloudwatch")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    ec2 = ctx.client("ec2")
    account_id = ctx.client("sts").get_caller_identity()["Account"]
    assert account_id.isdigit(), f"caller account id is not numeric: {account_id!r}"

    # Decidable preconditions BEFORE any create.
    import psycopg
    engine = "postgres"
    version = _default_engine_version(rds, engine)["EngineVersion"]
    klass, azs = _orderable_class_and_azs(rds, ec2, engine, version)
    n_sessions = _EXTRA + 1
    threshold = float(n_sessions - 1)

    subnet_group, sg_id = _network(ctx, 5432, azs)

    password = _random_master_password()
    inst_id = ctx.unique_name("sim2real-xsvc-inst-")
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id,
        Engine=engine,
        EngineVersion=version,
        DBInstanceClass=klass,
        AllocatedStorage=20,
        MasterUsername=_USER,
        MasterUserPassword=password,
        DBName=_DB,
        DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id],
        BackupRetentionPeriod=0,
        PubliclyAccessible=False,
        DeletionProtection=False,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))

    # --- SNS topic -> SQS queue, the alarm action's far end.
    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-topic-"),
        Tags=[{"Key": t["Key"], "Value": t["Value"]} for t in _TAGS],
    )["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=topic_arn))
    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-q-"))["QueueUrl"]
    ctx.on_cleanup(lambda: sqs.delete_queue(QueueUrl=queue_url))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]
    sqs.set_queue_attributes(
        QueueUrl=queue_url,
        Attributes={
            "Policy": json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "sns.amazonaws.com"},
                            "Action": "sqs:SendMessage",
                            "Resource": queue_arn,
                            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
                        }
                    ],
                }
            )
        },
    )
    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True
    )["SubscriptionArn"]
    ctx.on_cleanup(lambda: sns.unsubscribe(SubscriptionArn=sub_arn))
    assert sub_arn.startswith(topic_arn + ":"), (
        f"a same-account SQS subscription must be confirmed immediately; got {sub_arn!r}"
    )

    # --- The two alarms: identical except for the dimension value.
    def _put_alarm(name, dimension_value):
        cw.put_metric_alarm(
            AlarmName=name,
            AlarmDescription="sim2real obs-rds-1 connection-load alarm",
            Namespace="AWS/RDS",
            MetricName="DatabaseConnections",
            Dimensions=[{"Name": "DBInstanceIdentifier", "Value": dimension_value}],
            Statistic="Maximum",
            Period=60,
            EvaluationPeriods=1,
            Threshold=threshold,
            ComparisonOperator="GreaterThanOrEqualToThreshold",
            AlarmActions=[topic_arn],
            Tags=_TAGS,
        )

    alarm_name = ctx.unique_name("sim2real-xsvc-alarm-")
    _put_alarm(alarm_name, inst_id)
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[alarm_name]))
    ghost_id = ctx.unique_name("sim2real-xsvc-nosuch-")
    ghost_alarm = ctx.unique_name("sim2real-xsvc-ghost-")
    _put_alarm(ghost_alarm, ghost_id)
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[ghost_alarm]))

    def _ghost_still_insufficient(phase):
        state = _alarm(cw, ghost_alarm)["StateValue"]
        assert state == "INSUFFICIENT_DATA", (
            f"the control alarm on never-created instance {ghost_id!r} must stay "
            f"INSUFFICIENT_DATA; at {phase} it was {state!r}"
        )

    inst = _poll_until(
        lambda: _instance(rds, inst_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available",
        timeout_s=1800,
        interval_s=20,
        description=f"db instance {inst_id} reaching 'available'",
    )
    endpoint = inst.get("Endpoint") or {}
    address, port = endpoint.get("Address"), endpoint.get("Port")
    assert address and port, (
        f"{_DATAPLANE_MARKER}: instance {inst_id} is 'available' but reports no endpoint "
        f"address/port: {endpoint!r}"
    )
    address_dial, port_dial = ctx.endpoint_host(address, int(port))
    assert _instance(rds, ghost_id) is None, (
        f"the negative control requires an identifier that names no instance, but {ghost_id!r} "
        "exists"
    )

    # --- (a) baseline: metric visible, alarm settles in OK before any load.
    t0 = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=30)
    _poll_until(
        lambda: _datapoints(cw, inst_id, t0, datetime.datetime.now(datetime.timezone.utc)),
        lambda points: bool(points),
        timeout_s=_METRIC_BUDGET_S,
        interval_s=30,
        description=f"any AWS/RDS DatabaseConnections datapoint for {inst_id}",
    )
    baseline = _poll_until(
        lambda: _alarm(cw, alarm_name),
        lambda a: a["StateValue"] == "OK",
        timeout_s=_ALARM_BUDGET_S,
        interval_s=20,
        description=f"alarm {alarm_name} settling in OK before any session is opened",
    )
    assert baseline["StateValue"] == "OK", f"baseline alarm state was {baseline['StateValue']!r}"
    _ghost_still_insufficient("baseline")

    # --- (b) load: N engine-counted sessions held open.
    sessions = []
    ctx.on_cleanup(lambda: _close_all(sessions))

    probe = _pg_connect_with_retry(psycopg, address_dial, port_dial, password)
    sessions.append(probe)
    for _ in range(_EXTRA):
        sessions.append(_pg_connect(psycopg, address_dial, port_dial, password))
    opened_at = datetime.datetime.now(datetime.timezone.utc)
    count_sql = "SELECT count(*) FROM pg_stat_activity WHERE application_name = %s"
    engine_rows = _poll_until(
        lambda: _sql_rows(probe, count_sql, (_APP_NAME,)),
        lambda rows: rows == [(n_sessions,)],
        timeout_s=120,
        interval_s=5,
        description=f"pg_stat_activity counting all {n_sessions} sessions labelled {_APP_NAME!r}",
    )
    assert engine_rows == [(n_sessions,)], f"engine session count was {engine_rows!r}"

    hold_deadline = time.monotonic() + _HOLD_S
    samples = 0
    while time.monotonic() < hold_deadline:
        alive = [_sql_rows(c, "SELECT 1") for c in sessions]
        assert alive == [[(1,)]] * n_sessions, (
            f"all {n_sessions} sessions must answer SELECT 1 throughout the hold; at sample "
            f"{samples} got {alive!r}"
        )
        held = _sql_rows(probe, count_sql, (_APP_NAME,))
        assert held == [(n_sessions,)], (
            f"the engine must count {n_sessions} sessions for the whole hold; at sample {samples} "
            f"pg_stat_activity reported {held!r}"
        )
        samples += 1
        time.sleep(15)  # deliberate hold cadence, not a wait on AWS state
    assert samples >= 3, f"the {_HOLD_S}s hold took only {samples} liveness samples"

    # --- (c) ALARM, recorded in history, after the load began. Sessions stay open meanwhile.
    fired = _poll_until(
        lambda: _transition(_state_updates(cw, alarm_name), "OK", "ALARM", opened_at),
        lambda item: item is not None,
        timeout_s=_ALARM_BUDGET_S,
        interval_s=20,
        description=f"DescribeAlarmHistory recording {alarm_name} OK -> ALARM under load",
    )
    new_state = fired["data"]["newState"]
    reason = new_state.get("stateReason", "")
    assert f"threshold ({threshold})" in reason, (
        f"the ALARM StateReason must name the threshold {threshold}; got {reason!r}"
    )
    reason_data = new_state.get("stateReasonData") or {}
    assert reason_data.get("threshold") == threshold, (
        f"stateReasonData.threshold must be {threshold}; got {reason_data!r}"
    )
    recent = reason_data.get("recentDatapoints") or []
    assert recent and max(recent) >= threshold, (
        f"the datapoints that tripped the alarm must reach the threshold {threshold}; got "
        f"{recent!r}"
    )
    live_state = _alarm(cw, alarm_name)["StateValue"]
    assert live_state == "ALARM", (
        f"alarm {alarm_name} must be in ALARM while all {n_sessions} sessions are still open; "
        f"DescribeAlarms reported {live_state!r}"
    )
    _ghost_still_insufficient("under load")

    # --- (d) delivery: the ALARM notification arrives in SQS through SNS.
    inbox = []
    notes = _poll_until(
        lambda: _alarm_notes(_drain(sqs, queue_url, inbox), alarm_name),
        lambda found: any(b.get("NewStateValue") == "ALARM" for _, b in found),
        timeout_s=_DELIVERY_BUDGET_S,
        interval_s=5,
        description=f"an SNS ALARM notification for {alarm_name} in queue {queue_url}",
    )
    envelope, body = next((e, b) for e, b in notes if b.get("NewStateValue") == "ALARM")
    assert envelope.get("Type") == "Notification" and envelope.get("TopicArn") == topic_arn, (
        f"the SQS message must be an SNS Notification from {topic_arn}; got "
        f"Type={envelope.get('Type')!r} TopicArn={envelope.get('TopicArn')!r}"
    )
    trigger = body.get("Trigger") or {}
    assert (
        trigger.get("Namespace"),
        trigger.get("MetricName"),
        trigger.get("Threshold"),
    ) == ("AWS/RDS", "DatabaseConnections", threshold), (
        f"the notification's Trigger must name AWS/RDS DatabaseConnections at {threshold}; got "
        f"{trigger!r}"
    )
    dims = [(d.get("name"), d.get("value")) for d in trigger.get("Dimensions") or []]
    assert dims == [("DBInstanceIdentifier", inst_id)], (
        f"the notification must carry this instance's dimension; got {dims!r}"
    )
    assert f"threshold ({threshold})" in (body.get("NewStateReason") or ""), (
        f"the notification's NewStateReason must name the threshold; got "
        f"{body.get('NewStateReason')!r}"
    )

    # --- (e) recovery: close every session; ALARM -> OK after the close.
    _close_all(sessions)
    closed_at = datetime.datetime.now(datetime.timezone.utc)
    recovered = _poll_until(
        lambda: _transition(_state_updates(cw, alarm_name), "ALARM", "OK", closed_at),
        lambda item: item is not None,
        timeout_s=_ALARM_BUDGET_S,
        interval_s=20,
        description=f"DescribeAlarmHistory recording {alarm_name} ALARM -> OK after the close",
    )
    ok_reason = recovered["data"]["newState"].get("stateReason", "")
    assert f"threshold ({threshold})" in ok_reason, (
        f"the OK StateReason must name the threshold {threshold}; got {ok_reason!r}"
    )
    assert _alarm(cw, alarm_name)["StateValue"] == "OK", "alarm must read OK after recovery"

    # --- (f) negative control, asserted after the positive side delivered (the barrier).
    _drain(sqs, queue_url, inbox)
    _ghost_still_insufficient("after recovery")
    ghost_updates = _state_updates(cw, ghost_alarm)
    assert ghost_updates == [], (
        f"the control alarm on never-created {ghost_id!r} must record no state transition; got "
        f"{[i['HistorySummary'] for i in ghost_updates]!r}"
    )
    ghost_notes = _alarm_notes(inbox, ghost_alarm)
    assert ghost_notes == [], (
        f"no notification may be delivered for the control alarm; got {len(ghost_notes)}"
    )


# EC2 network teardown waits for AWS-managed ENIs to leave before it deletes. A resource in this
# VPC deletes ASYNCHRONOUSLY: its delete returns while its ENIs still sit in the subnet / security
# group, so an immediate DeleteSubnet / DeleteSecurityGroup / DeleteVpc fails with
# DependencyViolation. So wait (bounded) for the ENIs to go, retry DependencyViolation inside the
# same window, and raise a final failure naming the ENIs still attached.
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
        _time.sleep(10)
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
        _time.sleep(10)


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
