"""obs-elbv2-1-alb-target-reset-and-malformed-reply-are-elb-502-and-drive-only-the-elb-alarm."""
from __future__ import annotations

import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "obs-elbv2-1-alb-target-reset-and-malformed-reply-are-elb-502-and-drive-only-the-elb-alarm"
GROUP = "metrics-and-alarms"
SERVICES = ["cloudwatch", "ec2", "elbv2"]

_N_OK = 6         # well-formed requests the target answers normally
_N_RST = 4        # requests the target answers with a TCP RST and no reply
_N_JUNK = 3       # requests the target answers with bytes that are not an HTTP response

# ===== helpers (self-contained) =====
_TAG_KEY = "sim2real"
_NS = "AWS/ApplicationELB"

#: The target: a stdlib HTTP server started from user-data. It answers
#:   /health        200
#:   .../rst        nothing: the socket is closed with SO_LINGER 0, i.e. a TCP RST
#:   .../junk       raw bytes that are not an HTTP status line, then FIN
#:   anything else  200 "TARGET-200:<marker>"
_SERVER = r'''
import http.server, socketserver, socket, struct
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
        p = self.path.split("?", 1)[0]
        if p == "/health":
            return self._send(200, b"ok")
        if p.endswith("/rst"):
            self.close_connection = True
            self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            self.connection.close()
            return
        if p.endswith("/junk"):
            self.close_connection = True
            self.wfile.write(b"THIS IS NOT AN HTTP RESPONSE\r\n\r\n")
            self.wfile.flush()
            return
        return self._send(200, ("TARGET-200:" + MARKER).encode())
    def log_message(self, *a):
        pass
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    def handle_error(self, *a):
        pass
S(("", 80), H).serve_forever()
'''


def _user_data(marker):
    src = _SERVER.replace("__MARKER__", marker)
    return ("#!/bin/bash\ncat > /opt/sim2real_srv.py <<'PYEOF'\n" + src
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
    "InvalidSubnetID.NotFound", "InvalidAssociationID.NotFound", "ListenerNotFound", "ResourceNotFound"})


def _quiet(fn):
    """Teardown: tolerate only an already-gone resource; raise every other failure."""
    def _wrapped():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _GONE:
                raise
    return _wrapped


def _http(url, timeout=30):
    req = urllib.request.Request(url)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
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
        for _ in range(20):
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


def _security_group(ctx, vpc, desc, ingress):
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
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[ingress(sg)])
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
    return iid


def _drop_instances(ctx, ids):
    """One net for every instance appended to `ids`: terminate all first, then wait once."""
    ec2 = ctx.client("ec2")

    def _drop():
        if not ids:
            return
        try:
            ec2.terminate_instances(InstanceIds=list(ids))
            ec2.get_waiter("instance_terminated").wait(
                InstanceIds=list(ids), WaiterConfig={"Delay": 2, "MaxAttempts": 200})
        except Exception as exc:  # noqa: BLE001 - only a not-found is tolerated
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if teardown_code not in ("InvalidInstanceID.NotFound",):
                raise RuntimeError(
                    f"instances {ids!r} termination not confirmed: {exc}"
                ) from exc

    ctx.on_cleanup(_drop)


def _load_balancer(ctx, subnets, sg):
    elb = ctx.client("elbv2")
    name = ctx.unique_name("sim2real-o5lb-")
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
    name = ctx.unique_name("sim2real-o5tg-")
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


def _listener(ctx, lb_arn, tg_arn):
    elb = ctx.client("elbv2")
    arn = elb.create_listener(LoadBalancerArn=lb_arn, Protocol="HTTP", Port=80, DefaultActions=[
        {"Type": "forward", "TargetGroupArn": tg_arn}])["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(_quiet(lambda: elb.delete_listener(ListenerArn=arn)))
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


def _stat(ctx, metric, dims, start, statistic="Sum"):
    """Total of one statistic over every 60 s datapoint from `start` to now+3 min."""
    pts = ctx.client("cloudwatch").get_metric_statistics(
        Namespace=_NS, MetricName=metric, Dimensions=dims, StartTime=start,
        EndTime=datetime.now(timezone.utc) + timedelta(minutes=3), Period=60,
        Statistics=[statistic])["Datapoints"]
    return sum(p[statistic] for p in pts)


def _align_minute(margin_s=3, guard_s=20):
    """Block until `margin_s` into a fresh UTC minute that begins at least `guard_s` after now,
    and return that minute, so every warm-up request lands in an EARLIER 60 s bucket than the
    measured batch. A computed alignment with a deadline, not a fixed sleep."""
    start = (datetime.now(timezone.utc) + timedelta(seconds=guard_s)).replace(
        second=0, microsecond=0)
    deadline = time.monotonic() + 130
    while time.monotonic() < deadline:
        now = datetime.now(timezone.utc)
        minute = now.replace(second=0, microsecond=0)
        if minute > start and now.second >= margin_s:
            return minute
        time.sleep(1)
    raise AssertionError("the UTC clock did not advance a minute within 130 s")


def _alarm(ctx, metric, lb_dim, threshold):
    """A Sum-over-60s alarm on one AWS/ApplicationELB series of THIS load balancer."""
    cw = ctx.client("cloudwatch")
    name = ctx.unique_name("sim2real-o5alarm-")
    cw.put_metric_alarm(
        AlarmName=name, AlarmDescription=f"sim2real {CHECK}", Namespace=_NS, MetricName=metric,
        Dimensions=[{"Name": "LoadBalancer", "Value": lb_dim}], Statistic="Sum", Period=60,
        EvaluationPeriods=3, DatapointsToAlarm=1, Threshold=threshold,
        ComparisonOperator="GreaterThanOrEqualToThreshold", TreatMissingData="notBreaching",
        Tags=[{"Key": _TAG_KEY, "Value": CHECK}])
    ctx.on_cleanup(_quiet(lambda: cw.delete_alarms(AlarmNames=[name])))
    return name


def _alarm_state(ctx, name):
    alarms = ctx.client("cloudwatch").describe_alarms(AlarmNames=[name])["MetricAlarms"]
    assert len(alarms) == 1, f"describe_alarms({name!r}) returned {len(alarms)} alarms"
    return alarms[0]["StateValue"]
# ===== end helpers =====


def _body(ctx) -> None:
    """A target that answers with a TCP RST, or with bytes that are not an HTTP response, is
    reported to the client as the LOAD BALANCER's 502 and filed under the load balancer's codes,
    never the target's: ``HTTPCode_ELB_502_Count == N_RST + N_JUNK == HTTPCode_ELB_5XX_Count``,
    ``HTTPCode_ELB_504_Count == 0``, ``HTTPCode_Target_5XX_Count == 0``. Those requests DID choose
    a target, so ``RequestCount`` includes them, while ``HTTPCode_Target_2XX_Count`` counts only
    the normal replies. The telemetry then drives an action: an alarm on the ELB 502 series
    transitions to ALARM, while an identically shaped control alarm on the target 5XX series
    settles OK.

    No API response shows any of this: the 502s exist only because traffic crossed the load
    balancer's data plane and a real target misbehaved at the TCP/HTTP layer, the series are
    keyed by the ``app/<name>/<id>`` dimension string no ELBv2 response returns, and the alarm
    transition is CloudWatch acting asynchronously on those series. The sibling checks cover
    target-generated 5XX, an empty target group's 503 and idle-timeout 504; none cover a target
    whose reply is a reset or unparseable.

    The load balancer admits only this host's egress IP, so its load-balancer-scoped series hold
    this run's traffic alone.
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")

    # Only the runner's egress (ctx.ingress_cidrs()): an internet-facing ALB is scanned by strangers
    # within minutes, and their malformed probes would land in the load-balancer-scoped 4XX series.
    cidrs = ctx.ingress_cidrs()
    azs = _usable_azs(ec2, "t3.micro", 2)
    ami = _al2023_ami(ec2)
    vpc, subnets = _network(ctx, azs, 63)
    alb_sg = _security_group(ctx, vpc, "sim2real alb ingress from this run only", lambda sg: {
        "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80, "IpRanges": [{"CidrIp": c} for c in cidrs]})
    tgt_sg = _security_group(ctx, vpc, "sim2real target ingress from alb", lambda sg: {
        "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
        "UserIdGroupPairs": [{"GroupId": alb_sg}]})

    instance_ids = []
    _drop_instances(ctx, instance_ids)  # one net, registered before the first create
    iid_a = _instance(ctx, ami, subnets[0], tgt_sg, "A")
    instance_ids.append(iid_a)
    iid_b = _instance(ctx, ami, subnets[1], tgt_sg, "B")
    instance_ids.append(iid_b)
    lb_name, lb = _load_balancer(ctx, subnets, alb_sg)
    lb_arn = lb["LoadBalancerArn"]
    _tg_name, tg_arn = _target_group(ctx, vpc)
    _listener(ctx, lb_arn, tg_arn)

    ec2.get_waiter("instance_running").wait(InstanceIds=[iid_a, iid_b],
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    elb.register_targets(TargetGroupArn=tg_arn, Targets=[{"Id": iid_a}, {"Id": iid_b}])
    _wait_lb_active(ctx, lb_arn)
    _wait_healthy(ctx, tg_arn, [iid_a, iid_b])

    lb_id = lb_arn.rsplit("/", 1)[-1]
    lb_dim = f"app/{lb_name}/{lb_id}"
    assert lb_arn.endswith(":loadbalancer/" + lb_dim), f"LB ARN {lb_arn!r} does not end in {lb_dim!r}"

    n_bad = _N_RST + _N_JUNK
    elb_alarm = _alarm(ctx, "HTTPCode_ELB_502_Count", lb_dim, n_bad)
    tgt_alarm = _alarm(ctx, "HTTPCode_Target_5XX_Count", lb_dim, 1)

    base = ctx.endpoint_url(lb["DNSName"], scheme="http")
    _poll_until(lambda: _http(f"{base}/warm/ok")[0], lambda s: s == 200, timeout_s=180,
                interval_s=3, description="the listener forwarding to the healthy targets")

    # ---- measured batch: every request lands in minutes >= t0 -----------------------------
    t0 = _align_minute()
    for i in range(_N_OK):
        status, body = _http(f"{base}/m/ok")
        assert status == 200 and body.startswith(b"TARGET-200:"), (
            f"ok request {i} returned {status} {body[:60]!r}, expected 200 TARGET-200:*")
    for kind, n in (("rst", _N_RST), ("junk", _N_JUNK)):
        for i in range(n):
            status, body = _http(f"{base}/m/{kind}")
            assert status == 502 and b"TARGET-" not in body and b"NOT AN HTTP" not in body, (
                f"{kind} request {i} returned {status} {body[:80]!r}, expected the load "
                f"balancer's own 502 with none of the target's bytes")

    lbd = [{"Name": "LoadBalancer", "Value": lb_dim}]
    total = _N_OK + n_bad
    obs = {}
    obs["RequestCount"] = _poll_until(
        lambda: _stat(ctx, "RequestCount", lbd, t0), lambda v: v >= total, timeout_s=600,
        interval_s=15, description=f"RequestCount{{LoadBalancer={lb_dim}}} reaching {total}")
    obs["HTTPCode_ELB_502_Count"] = _poll_until(
        lambda: _stat(ctx, "HTTPCode_ELB_502_Count", lbd, t0), lambda v: v >= n_bad,
        timeout_s=600, interval_s=15, description=f"HTTPCode_ELB_502_Count reaching {n_bad}")
    obs["HTTPCode_ELB_5XX_Count"] = _poll_until(
        lambda: _stat(ctx, "HTTPCode_ELB_5XX_Count", lbd, t0), lambda v: v >= n_bad,
        timeout_s=600, interval_s=15, description=f"HTTPCode_ELB_5XX_Count reaching {n_bad}")
    obs["HTTPCode_Target_2XX_Count"] = _poll_until(
        lambda: _stat(ctx, "HTTPCode_Target_2XX_Count", lbd, t0), lambda v: v >= _N_OK,
        timeout_s=600, interval_s=15, description=f"HTTPCode_Target_2XX_Count reaching {_N_OK}")
    # Read AFTER every series from the same minutes has landed, so a zero is a decision.
    for m in ("HTTPCode_ELB_504_Count", "HTTPCode_Target_5XX_Count", "HTTPCode_Target_4XX_Count"):
        obs[m] = _stat(ctx, m, lbd, t0)

    assert obs["HTTPCode_ELB_502_Count"] == n_bad == obs["HTTPCode_ELB_5XX_Count"], (
        f"ELB 502={obs['HTTPCode_ELB_502_Count']} 5XX={obs['HTTPCode_ELB_5XX_Count']}, expected both "
        f"exactly {n_bad} ({_N_RST} reset + {_N_JUNK} malformed replies); all observations {obs!r}")
    assert obs["HTTPCode_ELB_504_Count"] == 0, (
        f"HTTPCode_ELB_504_Count = {obs['HTTPCode_ELB_504_Count']}: a reset or malformed reply is a "
        f"502, not a timeout; all observations {obs!r}")
    assert obs["HTTPCode_Target_5XX_Count"] == 0 and obs["HTTPCode_Target_4XX_Count"] == 0, (
        f"the target never produced a status code for the bad requests, yet Target 5XX="
        f"{obs['HTTPCode_Target_5XX_Count']} 4XX={obs['HTTPCode_Target_4XX_Count']}; all {obs!r}")
    assert obs["RequestCount"] == total, (
        f"RequestCount = {obs['RequestCount']}, expected exactly {total}: the {n_bad} requests "
        f"that drew a 502 still chose a target; all observations {obs!r}")
    assert obs["HTTPCode_Target_2XX_Count"] == _N_OK, (
        f"HTTPCode_Target_2XX_Count = {obs['HTTPCode_Target_2XX_Count']}, expected exactly "
        f"{_N_OK}; all observations {obs!r}")

    # ---- telemetry drives an action: only the ELB-attributed alarm fires ----------------------
    state = _poll_until(lambda: _alarm_state(ctx, elb_alarm), lambda s: s == "ALARM",
                        timeout_s=600, interval_s=15,
                        description=f"alarm on HTTPCode_ELB_502_Count >= {n_bad} entering ALARM")
    assert state == "ALARM", f"ELB 502 alarm is {state!r}"
    control = _poll_until(lambda: _alarm_state(ctx, tgt_alarm),
                          lambda s: s != "INSUFFICIENT_DATA", timeout_s=300, interval_s=15,
                          description="control alarm on HTTPCode_Target_5XX_Count leaving "
                                      "INSUFFICIENT_DATA")
    assert control == "OK", (
        f"the control alarm on HTTPCode_Target_5XX_Count >= 1 is {control!r} after the ELB alarm "
        f"fired; the target generated no 5XX, so it must be 'OK'")


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-cloudwatch-metrics.html
@tags(
    "concern:data-plane",
    "concern:metrics",
    "dp:endpoint",
    "plane:data",
    "axis:happy-path",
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
