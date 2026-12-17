"""obs-elbv2-2-alb-idle-silence-then-target-5xx-drives-alarm-through-sns-to-sqs."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "obs-elbv2-2-alb-idle-silence-then-target-5xx-drives-alarm-through-sns-to-sqs"
GROUP = "metrics-and-alarms"
SERVICES = ["cloudwatch", "ec2", "elbv2", "sns", "sqs"]

#: The 5xx alarm fires at Sum >= this many target-generated 500s in one 60 s period.
_N_5XX = 5
#: Ceiling on the metric-driven transition, end to end.
_ALARM_BOUND_S = 600

# ===== helpers (self-contained) =====
_TAG_KEY = "sim2real"
_NS = "AWS/ApplicationELB"

#: The target: a stdlib HTTP server started from user-data. /health answers 200; every other
#: path answers 500 "TARGET-500:<marker>", so each forwarded request is a TARGET-generated 5xx.
_SERVER = r'''
import http.server, socketserver
MARKER = "__MARKER__"
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        if self.path.split("?", 1)[0] == "/health":
            return self._send(200, b"ok")
        return self._send(500, ("TARGET-500:" + MARKER).encode())
    def log_message(self, *a):
        pass
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
S(("", 80), H).serve_forever()
'''


def _user_data(marker):
    return ("#!/bin/bash\ncat > /opt/sim2real_srv.py <<'PYEOF'\n"
            + _SERVER.replace("__MARKER__", marker)
            + "\nPYEOF\nnohup python3 /opt/sim2real_srv.py >/dev/null 2>&1 &\n")


def _tags(name):
    return [{"Key": "Name", "Value": name}, {"Key": _TAG_KEY, "Value": CHECK}]


def _poll_until(probe, predicate, *, timeout_s=60, interval_s=2.0, description="condition"):
    """Bounded retry. RAISES on timeout, quoting the last observation."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


#: Teardown error codes that mean the resource is already gone; every other failure is raised.
_GONE = frozenset({
    "InvalidInternetGatewayID.NotFound", "Gateway.NotAttached", "InvalidRouteTableID.NotFound",
    "InvalidSubnetID.NotFound", "InvalidAssociationID.NotFound", "ListenerNotFound", "RuleNotFound",
    "NotFound", "ResourceNotFound", "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"})


def _quiet(fn):
    """Teardown: tolerate only an already-gone resource; raise every other failure."""
    def _wrapped():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _GONE:
                raise
    return _wrapped


def _http(url, timeout=30, headers=None):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers or {}),
                                    timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _usable_azs(ec2, instance_type, need):
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert len(usable) >= need, (
        f"need {need} available AZs offering {instance_type!r}, found {usable!r} "
        f"(offerings {sorted(offered)!r})")
    return usable[:need]


def _al2023_ami(ec2):
    images = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
        {"Name": "architecture", "Values": ["x86_64"]},
        {"Name": "state", "Values": ["available"]},
    ])["Images"]
    assert images, "describe_images found no Amazon-owned al2023 x86_64 AMI in this region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _network(ctx, azs, cidr_second_octet):
    """Own VPC + IGW + one public subnet per AZ. Never the default VPC."""
    ec2 = ctx.client("ec2")
    base = f"10.{cidr_second_octet}"
    vpc = ec2.create_vpc(CidrBlock=f"{base}.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": _tags(ctx.unique_name("sim2real-vpc-"))}])["Vpc"]["VpcId"]

    def _drop_vpc():
        for _ in range(10):
            try:
                _delete_net(ec2, "delete_vpc", VpcId=vpc)
                return
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "InvalidVpcID.NotFound":
                    return
                time.sleep(6)
        raise RuntimeError(f"vpc {vpc} could not be deleted")

    ctx.on_cleanup(_drop_vpc)
    igw = ec2.create_internet_gateway(TagSpecifications=[
        {"ResourceType": "internet-gateway", "Tags": _tags(ctx.unique_name("sim2real-igw-"))}]
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_quiet(lambda: _delete_net(ec2, "delete_internet_gateway", InternetGatewayId=igw)))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(_quiet(lambda: _delete_net(ec2, "detach_internet_gateway", InternetGatewayId=igw, VpcId=vpc)))
    rtb = ec2.create_route_table(VpcId=vpc, TagSpecifications=[
        {"ResourceType": "route-table", "Tags": _tags(ctx.unique_name("sim2real-rtb-"))}]
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_quiet(lambda: _delete_net(ec2, "delete_route_table", RouteTableId=rtb)))
    ec2.create_route(RouteTableId=rtb, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    subnets = []
    for i, az in enumerate(azs):
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=f"{base}.{i}.0/24", AvailabilityZone=az,
                                TagSpecifications=[{"ResourceType": "subnet", "Tags": _tags(
                                    ctx.unique_name("sim2real-sn-"))}])["Subnet"]["SubnetId"]
        ctx.on_cleanup(_quiet(lambda s=sid: _delete_net(ec2, "delete_subnet", SubnetId=s)))
        ec2.modify_subnet_attribute(SubnetId=sid, MapPublicIpOnLaunch={"Value": True})
        assoc = ec2.associate_route_table(RouteTableId=rtb, SubnetId=sid)["AssociationId"]
        ctx.on_cleanup(_quiet(lambda a=assoc: ec2.disassociate_route_table(AssociationId=a)))
        subnets.append(sid)
    return vpc, subnets


def _security_group(ctx, vpc, desc, permissions):
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-sg-")
    sg = ec2.create_security_group(GroupName=name, Description=desc, VpcId=vpc, TagSpecifications=[
        {"ResourceType": "security-group", "Tags": _tags(name)}])["GroupId"]

    def _drop():
        # ENIs of the load balancer and instances release this group asynchronously.
        for _ in range(40):
            try:
                _delete_net(ec2, "delete_security_group", GroupId=sg)
                return
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "InvalidGroup.NotFound":
                    return
                time.sleep(6)
        raise RuntimeError(f"security group {sg} could not be deleted")

    ctx.on_cleanup(_drop)
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=permissions(sg))
    return sg


def _instance(ctx, ami, subnet, sg, marker):
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-tgt-")
    iid = ec2.run_instances(
        ImageId=ami, InstanceType="t3.micro", MinCount=1, MaxCount=1, SubnetId=subnet,
        SecurityGroupIds=[sg], UserData=_user_data(marker),
        TagSpecifications=[{"ResourceType": "instance", "Tags": _tags(name)},
                           {"ResourceType": "volume", "Tags": _tags(name)}],
    )["Instances"][0]["InstanceId"]

    def _drop():
        try:
            ec2.terminate_instances(InstanceIds=[iid])
            ec2.get_waiter("instance_terminated").wait(
                InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 200})
        except Exception as exc:  # noqa: BLE001 - only a not-found is tolerated
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if teardown_code not in ("InvalidInstanceID.NotFound",):
                raise RuntimeError(
                    f"instance {iid} termination not confirmed: {exc}"
                ) from exc

    ctx.on_cleanup(_drop)
    return iid


def _load_balancer(ctx, subnets, sg):
    elb = ctx.client("elbv2")
    name = ctx.unique_name("sim2real-alb-")
    lb = elb.create_load_balancer(Name=name, Subnets=subnets, SecurityGroups=[sg],
                                  Scheme="internet-facing", Type="application",
                                  Tags=_tags(name))["LoadBalancers"][0]
    arn = lb["LoadBalancerArn"]

    def _drop():
        try:
            elb.delete_load_balancer(LoadBalancerArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
                raise
            return
        for _ in range(90):
            try:
                elb.describe_load_balancers(LoadBalancerArns=[arn])
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
                    raise
                return
            time.sleep(2)
        raise RuntimeError(f"load balancer {arn} still described after delete")

    ctx.on_cleanup(_drop)
    return name, lb


def _target_group(ctx, vpc):
    elb = ctx.client("elbv2")
    name = ctx.unique_name("sim2real-atg-")
    tg = elb.create_target_group(
        Name=name, Protocol="HTTP", Port=80, VpcId=vpc, TargetType="instance",
        HealthCheckProtocol="HTTP", HealthCheckPath="/health", HealthCheckIntervalSeconds=5,
        HealthCheckTimeoutSeconds=2, HealthyThresholdCount=2, UnhealthyThresholdCount=2,
        Matcher={"HttpCode": "200"}, Tags=_tags(name))["TargetGroups"][0]
    arn = tg["TargetGroupArn"]

    def _drop():
        for _ in range(15):
            try:
                elb.delete_target_group(TargetGroupArn=arn)
                return
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "TargetGroupNotFound":
                    return
                time.sleep(4)
        raise RuntimeError(f"target group {arn} could not be deleted")

    ctx.on_cleanup(_drop)
    elb.modify_target_group_attributes(TargetGroupArn=arn, Attributes=[
        {"Key": "deregistration_delay.timeout_seconds", "Value": "5"}])
    return name, arn


def _listener(ctx, lb_arn, default_action):
    elb = ctx.client("elbv2")
    arn = elb.create_listener(LoadBalancerArn=lb_arn, Protocol="HTTP", Port=80,
                              DefaultActions=[default_action])["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(_quiet(lambda: elb.delete_listener(ListenerArn=arn)))
    return arn


def _header_rule(ctx, listener_arn, priority, header, value, tg_arn):
    """Forward only requests carrying a header value this run minted. Anything else -- a stranger,
    or a sibling run on the same egress address still talking to a recycled load-balancer IP --
    falls through to the fixed-response default, which chooses no target and so is not counted in
    RequestCount or any target metric this check reads."""
    elb = ctx.client("elbv2")
    arn = elb.create_rule(ListenerArn=listener_arn, Priority=priority, Conditions=[
        {"Field": "http-header", "HttpHeaderConfig": {"HttpHeaderName": header, "Values": [value]}}],
        Actions=[{"Type": "forward", "TargetGroupArn": tg_arn}])["Rules"][0]["RuleArn"]
    ctx.on_cleanup(_quiet(lambda: elb.delete_rule(RuleArn=arn)))
    return arn


def _wait_lb_active(ctx, arn):
    elb = ctx.client("elbv2")
    lb = _poll_until(lambda: elb.describe_load_balancers(LoadBalancerArns=[arn])["LoadBalancers"][0],
                     lambda x: x["State"]["Code"] in ("active", "failed"), timeout_s=600,
                     interval_s=10, description="load balancer leaving 'provisioning'")
    assert lb["State"]["Code"] == "active", f"load balancer state {lb['State']!r}, expected active"
    return lb


def _wait_healthy(ctx, tg_arn, ids):
    elb = ctx.client("elbv2")

    def _states():
        return {d["Target"]["Id"]: d["TargetHealth"]["State"] for d in
                elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]}

    return _poll_until(_states, lambda s: all(s.get(i) == "healthy" for i in ids),
                       timeout_s=720, interval_s=10,
                       description=f"targets {ids!r} reaching 'healthy' in {tg_arn}")


def _topic(ctx):
    sns = ctx.client("sns")
    arn = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-t-"),
                           Tags=[{"Key": _TAG_KEY, "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_quiet(lambda: sns.delete_topic(TopicArn=arn)))
    return arn


def _queue(ctx):
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-q-"),
                           tags={_TAG_KEY: CHECK})["QueueUrl"]
    ctx.on_cleanup(_quiet(lambda: sqs.delete_queue(QueueUrl=url)))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _allow_topic(ctx, queue_url, queue_arn, topic_arn):
    ctx.client("sqs").set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}]})})


def _subscribe(ctx, topic_arn, queue_arn):
    sns = ctx.client("sns")
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_quiet(lambda: sns.unsubscribe(SubscriptionArn=sub)))
    return sub


def _alarm(ctx, name, metric, dims, threshold, missing, actions):
    cw = ctx.client("cloudwatch")
    cw.put_metric_alarm(
        AlarmName=name, Namespace=_NS, MetricName=metric, Dimensions=dims, Statistic="Sum",
        Period=60, EvaluationPeriods=1, Threshold=threshold,
        ComparisonOperator="GreaterThanOrEqualToThreshold", TreatMissingData=missing,
        AlarmActions=actions, Tags=[{"Key": _TAG_KEY, "Value": CHECK}])
    ctx.on_cleanup(_quiet(lambda: cw.delete_alarms(AlarmNames=[name])))
    return name


def _alarm_state(ctx, name):
    (a,) = ctx.client("cloudwatch").describe_alarms(AlarmNames=[name])["MetricAlarms"]
    return a


def _drain(ctx, queue_url, wait_s=5):
    """Receive and delete one batch; returns the SNS envelopes (parsed) it held."""
    sqs = ctx.client("sqs")
    out = []
    for m in sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                                 WaitTimeSeconds=wait_s).get("Messages", []):
        out.append(json.loads(m["Body"]))
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])
    return out


def _dims(**kv):
    return [{"Name": k, "Value": v} for k, v in kv.items()]
# ===== end helpers =====


def _body(ctx) -> None:
    """An idle internet-facing ALB counts no requests: every RequestCount datapoint in a 5-minute
    get_metric_statistics window reads Sum 0 (real AWS publishes one zero-valued datapoint in a
    new ALB's first minute and otherwise nothing), while (control) HealthyHostCount for the same
    load balancer does publish. Two RequestCount alarms (Sum, Period 60, EvaluationPeriods 1) that differ only
    in TreatMissingData then split on that silence: `missing` stays INSUFFICIENT_DATA and
    `notBreaching` goes OK. Real target-generated 500s then drive an HTTPCode_Target_5XX_Count
    >= N alarm from OK to ALARM with no SetAlarmState anywhere: the reason is CloudWatch's own
    "Threshold Crossed" text over a datapoint >= N, and the SNS action delivers that same
    transition, reason and trigger into an SQS queue. The traffic also lifts both RequestCount
    alarms out of their idle states into ALARM.

    No API response shows it: every state here is minted by CloudWatch evaluating series that only
    real requests through the load balancer create (or, for the idle half, that their absence
    leaves empty), and the far end is an asynchronous SNS -> SQS delivery. No single response
    carries any of it.

    Controls: every request must come back as the TARGET's own 500 (its marker in the body), so
    the 5xx count cannot come from load-balancer-generated errors; the load balancer's security
    group admits only this runner and only requests carrying this run's minted header reach a
    target (everything else gets a fixed response, which RequestCount does not count), so the idle
    window is idle by construction rather than by luck;
    the 5xx alarm is held at OK before traffic starts, so ALARM is a transition, not an initial
    state.
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    cw = ctx.client("cloudwatch")

    # Only the runner's egress (ctx.ingress_cidrs()): a public ALB is scanned by strangers within
    # minutes, and every stranger's request would land in the RequestCount this check asserts.
    client_cidrs = ctx.ingress_cidrs()
    azs = _usable_azs(ec2, "t3.micro", 2)
    ami = _al2023_ami(ec2)
    vpc, subnets = _network(ctx, azs, 81)
    alb_sg = _security_group(ctx, vpc, "sim2real alb ingress from this runner only", lambda sg: [{
        "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80, "IpRanges": [{"CidrIp": c} for c in client_cidrs]}])
    tgt_sg = _security_group(ctx, vpc, "sim2real target ingress from the alb", lambda sg: [{
        "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
        "UserIdGroupPairs": [{"GroupId": alb_sg}]}])

    marker = ctx.unique_name("m")
    iid = _instance(ctx, ami, subnets[0], tgt_sg, marker)
    lb_name, lb = _load_balancer(ctx, subnets, alb_sg)
    lb_arn = lb["LoadBalancerArn"]
    tg_name, tg_arn = _target_group(ctx, vpc)
    listener = _listener(ctx, lb_arn, {"Type": "fixed-response", "FixedResponseConfig": {
        "StatusCode": "404", "ContentType": "text/plain", "MessageBody": "ALB-DEFAULT"}})
    token = ctx.unique_name("t")
    run_hdr = {"X-Sim2real-Run": token}
    _header_rule(ctx, listener, 10, "X-Sim2real-Run", token, tg_arn)

    topic = _topic(ctx)
    q_url, q_arn = _queue(ctx)
    _allow_topic(ctx, q_url, q_arn, topic)
    _subscribe(ctx, topic, q_arn)

    lb_dim = f"app/{lb_name}/{lb_arn.rsplit('/', 1)[-1]}"
    tg_dim = f"targetgroup/{tg_name}/{tg_arn.rsplit('/', 1)[-1]}"
    lbd = _dims(LoadBalancer=lb_dim)
    a_missing = _alarm(ctx, ctx.unique_name("sim2real-xsvc-rc-missing-"), "RequestCount", lbd,
                       1.0, "missing", [])
    a_notbr = _alarm(ctx, ctx.unique_name("sim2real-xsvc-rc-notbr-"), "RequestCount", lbd,
                     1.0, "notBreaching", [])
    a_5xx = _alarm(ctx, ctx.unique_name("sim2real-xsvc-t5xx-"), "HTTPCode_Target_5XX_Count", lbd,
                   float(_N_5XX), "notBreaching", [topic])

    ec2.get_waiter("instance_running").wait(InstanceIds=[iid],
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    elb.register_targets(TargetGroupArn=tg_arn, Targets=[{"Id": iid}])
    _wait_lb_active(ctx, lb_arn)
    _wait_healthy(ctx, tg_arn, [iid])

    # TreatMissingData splits on silence: notBreaching evaluates the empty period as good, missing
    # leaves the alarm INSUFFICIENT_DATA. Polled as a joint state rather than read once: measured,
    # a new ALB publishes ONE zero-valued RequestCount datapoint in its first minute, which can
    # briefly evaluate the `missing` twin to OK before the empty periods return it.
    _poll_until(lambda: (_alarm_state(ctx, a_notbr)["StateValue"],
                         _alarm_state(ctx, a_5xx)["StateValue"],
                         _alarm_state(ctx, a_missing)["StateValue"]),
                lambda s: s == ("OK", "OK", "INSUFFICIENT_DATA"), timeout_s=420, interval_s=10,
                description="idle split: notBreaching RequestCount OK, notBreaching 5xx OK, "
                            "missing RequestCount INSUFFICIENT_DATA")

    # Control: the load balancer IS publishing, so the silence below is about requests, not about
    # a pipeline that never emits.
    _poll_until(lambda: cw.get_metric_statistics(
        Namespace=_NS, MetricName="HealthyHostCount",
        Dimensions=_dims(TargetGroup=tg_dim, LoadBalancer=lb_dim),
        StartTime=datetime.now(timezone.utc) - timedelta(minutes=10),
        EndTime=datetime.now(timezone.utc), Period=60, Statistics=["Maximum"])["Datapoints"],
        lambda pts: len(pts) > 0, timeout_s=300, interval_s=15,
        description="HealthyHostCount datapoints for the idle load balancer")
    now = datetime.now(timezone.utc)
    idle = cw.get_metric_statistics(Namespace=_NS, MetricName="RequestCount", Dimensions=lbd,
                                    StartTime=now - timedelta(minutes=5), EndTime=now, Period=60,
                                    Statistics=["Sum"])["Datapoints"]
    # Measured on real AWS: the window may hold the ALB's zero-valued startup datapoint, never a
    # counted request. "No request counted" is the contract, so every datapoint must read 0.
    assert all(p["Sum"] == 0.0 for p in idle), (
        f"an idle ALB must count no requests in the 5-minute window, got {idle!r}")

    # Real target 500s, in batches, until the metric (not SetAlarmState) moves every alarm.
    url = ctx.endpoint_url(lb["DNSName"], scheme="http") + "/boom"
    expect = f"TARGET-500:{marker}".encode()
    sent = 0
    deadline = time.monotonic() + _ALARM_BOUND_S
    states = {}
    while time.monotonic() < deadline:
        for _ in range(_N_5XX):
            status, body = _http(url, headers=run_hdr)
            assert (status, body) == (500, expect), (
                f"request {sent} must be the target's own 500, got {status} {body[:80]!r}")
            sent += 1
        states = {n: _alarm_state(ctx, n)["StateValue"] for n in (a_5xx, a_missing, a_notbr)}
        if set(states.values()) == {"ALARM"}:
            break
        time.sleep(5)
    assert set(states.values()) == {"ALARM"}, (
        f"after {sent} target 500s within {_ALARM_BOUND_S}s every alarm must read ALARM, "
        f"got {states!r}")

    alarm = _alarm_state(ctx, a_5xx)
    reason = alarm["StateReason"]
    assert reason.startswith("Threshold Crossed: 1 datapoint") and reason.endswith(
        f"was greater than or equal to the threshold ({float(_N_5XX)})."), (
        f"the 5xx alarm reason must be CloudWatch's own threshold-crossing text, got {reason!r}")
    data = json.loads(alarm["StateReasonData"])
    assert data["threshold"] == float(_N_5XX) and data["recentDatapoints"][0] >= _N_5XX, (
        f"the breaching datapoint must be >= {_N_5XX}, StateReasonData {data!r}")
    hist = [h["HistorySummary"] for page in cw.get_paginator("describe_alarm_history").paginate(
        AlarmName=a_5xx, HistoryItemType="StateUpdate") for h in page["AlarmHistoryItems"]]
    assert "Alarm updated from OK to ALARM" in hist, (
        f"the 5xx alarm history must record the OK -> ALARM transition, got {hist!r}")

    # The far end: the SNS action delivered that exact transition into the queue.
    got = []

    def _collect():
        got.extend(json.loads(e["Message"]) for e in _drain(ctx, q_url)
                   if e.get("Type") == "Notification")
        return [m for m in got if m.get("AlarmName") == a_5xx and m.get("NewStateValue") == "ALARM"]

    (msg, *_rest) = _poll_until(_collect, lambda ms: len(ms) > 0, timeout_s=180, interval_s=1,
                                description=f"the ALARM notification for {a_5xx} reaching SQS")
    trig = msg["Trigger"]
    assert (msg["OldStateValue"], msg["NewStateReason"]) == ("OK", reason), (
        f"the delivered notification must carry the OK -> ALARM transition and the alarm's reason, "
        f"got {msg['OldStateValue']!r} / {msg['NewStateReason']!r}")
    assert (trig["MetricName"], trig["Namespace"], trig["Threshold"]) == (
        "HTTPCode_Target_5XX_Count", _NS, float(_N_5XX)), f"notification trigger {trig!r}"
    assert {"value": lb_dim, "name": "LoadBalancer"} in trig["Dimensions"], (
        f"notification trigger must name LoadBalancer={lb_dim!r}, got {trig['Dimensions']!r}")


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/AlarmThatSendsEmail.html
@tags(
    "axis:happy-path",
    "concern:data-plane",
    "concern:metrics",
    "concern:eventing",
    "dp:endpoint",
    "plane:data",
    "cap:c1",
    "cap:c5",
    "timing:real-time",
)
def run(ctx) -> None:
    """Runs the claims in `_body`, then this check's teardowns inside its own budget: an ALB's
    ENIs outlive DeleteLoadBalancer, so the VPC teardown needs longer than the default cleanup window."""
    try:
        _body(ctx)
    finally:
        ctx.run_cleanups()


# A load balancer or instance in this VPC releases its ENIs after its delete returns, so each network
# delete waits for the ENIs to go and retries DependencyViolation inside one window shared by all of
# this check's network deletes, then raises naming the ENIs still attached.
_NET_TEARDOWN_S = 630.0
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
