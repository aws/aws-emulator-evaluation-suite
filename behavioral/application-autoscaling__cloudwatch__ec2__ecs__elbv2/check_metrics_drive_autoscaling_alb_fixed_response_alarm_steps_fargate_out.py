"""metrics-drive-autoscaling-alb-fixed-response-alarm-steps-fargate-out."""
from __future__ import annotations

import datetime
import http.client
import json
import threading
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metrics-drive-autoscaling-alb-fixed-response-alarm-steps-fargate-out"
GROUP = 'scaling-policies'
SERVICES = ['application-autoscaling', 'cloudwatch', 'ec2', 'ecs', 'elbv2']

_START_COUNT = 1
_MIN_CAPACITY = 1
_MAX_CAPACITY = 4
_STEP = 2
_COOLDOWN = 600
#: Requests per minute. Burst is ~3x over the threshold and trickle ~25x under it.
_THRESHOLD = 300.0
_BURST_RPS = 15.0
_TRICKLE_RPS = 0.2

_ALARM_S = 900.0
_SCALE_OUT_S = 600.0

_NS = 'ecs'
_DIM = 'ecs:service:DesiredCount'
_IMAGE = 'public.ecr.aws/docker/library/busybox:latest'
_RUNNING_S = 300.0
_HTTP_READY_S = 600.0


def _utcnow():
    return datetime.datetime.now(datetime.timezone.utc)


def _code(exc):
    return exc.response.get('Error', {}).get('Code')


def _quiet(what, fn, *, raise_on_leak=False, **kwargs):
    """Idempotent teardown step: a NotFound is success, anything else is reported by name.

    The in-body `_release` only reports a leak; the registered cleanups go through
    `_quiet_cleanup`, which raises it instead."""
    try:
        fn(**kwargs)
    except ClientError as exc:
        code = _code(exc) or ''
        if 'NotFound' in code or code in {'ObjectNotFoundException', 'ServiceNotActiveException'}:
            return
        if raise_on_leak:
            raise RuntimeError(f'{what}: {code}') from exc
        print(f'{what}: {code}')


def _quiet_cleanup(what, fn, **kwargs):
    """`_quiet` for a registered cleanup: a leak raises, so it lands in the cleanup detail."""
    _quiet(what, fn, raise_on_leak=True, **kwargs)


def _poll_until(probe, predicate, *, timeout_s, interval_s=5.0, description='condition'):
    """Bounded retry with a deadline that RAISES on timeout, never returns its last value."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f'{description} not observed within {timeout_s}s; last saw {last!r}')


def _tagspec(kind, name):
    return [{'ResourceType': kind, 'Tags': [{'Key': 'Name', 'Value': name},
                                            {'Key': 'sim2real', 'Value': CHECK}]}]


class _Traffic:
    """Real HTTP load against the ALB at a settable rate, across several workers.

    Not a Thread subclass: it records the last errors and the 200 count so the check can prove
    the requests it claims drove the metric actually reached the listener."""

    def __init__(self, url, workers=8):
        self.url, self.workers, self.rps = url, workers, _TRICKLE_RPS
        self.ok = 0
        self.errors = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._threads = [threading.Thread(target=self._loop, daemon=True) for _ in range(workers)]

    def start(self):
        for t in self._threads:
            t.start()

    def stop(self):
        self._stop.set()
        for t in self._threads:
            t.join(timeout=15)

    def _loop(self):
        while not self._stop.is_set():
            began = time.monotonic()
            try:
                with urllib.request.urlopen(self.url, timeout=10) as resp:
                    resp.read()
                    good = resp.status == 200
                with self._lock:
                    self.ok += int(good)
            except (urllib.error.URLError, http.client.HTTPException, ConnectionError, TimeoutError) as exc:  # recorded, asserted on by the check
                with self._lock:
                    self.errors = (self.errors + [f'{type(exc).__name__}: {exc}'])[-5:]
            self._stop.wait(max(0.0, self.workers / self.rps - (time.monotonic() - began)))


def _estate(ctx, name):
    """A self-owned two-AZ public VPC, an internet-facing ALB answering 200 on :80 to this host
    only, and a one-task Fargate service to be the scalable target. No default VPC is assumed."""
    ec2 = ctx.client('ec2')
    ecs = ctx.client('ecs')
    elb = ctx.client('elbv2')
    # The listener admits only the runner's egress (ctx.ingress_cidrs()), never the internet.
    host_cidrs = ctx.ingress_cidrs()
    zones = sorted(z['ZoneName'] for z in ec2.describe_availability_zones(
        Filters=[{'Name': 'state', 'Values': ['available']},
                 {'Name': 'zone-type', 'Values': ['availability-zone']}])['AvailabilityZones'])
    assert len(zones) >= 2, f'an ALB needs two availability zones; {ctx.region} offers {zones!r}'
    e = {}
    e['vpc'] = ec2.create_vpc(CidrBlock='10.43.0.0/16',
                              TagSpecifications=_tagspec('vpc', name))['Vpc']['VpcId']
    ctx.on_cleanup(lambda: _quiet_cleanup(f'vpc {e["vpc"]}', ec2.delete_vpc, VpcId=e['vpc']))
    e['igw'] = ec2.create_internet_gateway(
        TagSpecifications=_tagspec('internet-gateway', name))['InternetGateway']['InternetGatewayId']
    ctx.on_cleanup(lambda: _quiet_cleanup(f'igw {e["igw"]}', ec2.delete_internet_gateway,
                                  InternetGatewayId=e['igw']))
    ec2.attach_internet_gateway(InternetGatewayId=e['igw'], VpcId=e['vpc'])
    ctx.on_cleanup(lambda: _quiet_cleanup(f'igw attachment {e["igw"]}', ec2.detach_internet_gateway,
                                  InternetGatewayId=e['igw'], VpcId=e['vpc']))
    e['rt'] = ec2.create_route_table(
        VpcId=e['vpc'], TagSpecifications=_tagspec('route-table', name))['RouteTable']['RouteTableId']
    ctx.on_cleanup(lambda: _quiet_cleanup(f'route table {e["rt"]}', ec2.delete_route_table,
                                  RouteTableId=e['rt']))
    ec2.create_route(RouteTableId=e['rt'], DestinationCidrBlock='0.0.0.0/0', GatewayId=e['igw'])
    e['subnets'], e['assocs'] = [], []
    for i, zone in enumerate(zones[:2]):
        sn = ec2.create_subnet(VpcId=e['vpc'], CidrBlock=f'10.43.{i}.0/24', AvailabilityZone=zone,
                               TagSpecifications=_tagspec('subnet', name))['Subnet']['SubnetId']
        e['subnets'].append(sn)
        ctx.on_cleanup(lambda sn=sn: _quiet_cleanup(f'subnet {sn}', ec2.delete_subnet, SubnetId=sn))
        assoc = ec2.associate_route_table(RouteTableId=e['rt'], SubnetId=sn)['AssociationId']
        e['assocs'].append(assoc)
        ctx.on_cleanup(lambda a=assoc: _quiet_cleanup(f'rt association {a}', ec2.disassociate_route_table,
                                              AssociationId=a))
    e['sg'] = ec2.create_security_group(
        GroupName=name, Description=f'sim2real {CHECK}', VpcId=e['vpc'],
        TagSpecifications=_tagspec('security-group', name))['GroupId']
    ctx.on_cleanup(lambda: _quiet_cleanup(f'security group {e["sg"]}', ec2.delete_security_group,
                                  GroupId=e['sg']))
    ec2.authorize_security_group_ingress(GroupId=e['sg'], IpPermissions=[{
        'IpProtocol': 'tcp', 'FromPort': 80, 'ToPort': 80,
        'IpRanges': [{'CidrIp': c, 'Description': 'this check host only'} for c in host_cidrs]}])

    lb = elb.create_load_balancer(Name=name, Subnets=e['subnets'], SecurityGroups=[e['sg']],
                                  Scheme='internet-facing', Type='application',
                                  Tags=[{'Key': 'sim2real', 'Value': CHECK}])['LoadBalancers'][0]
    e['lb_arn'], e['dns'] = lb['LoadBalancerArn'], lb['DNSName']
    ctx.on_cleanup(lambda: _quiet_cleanup(f'load balancer {name}', elb.delete_load_balancer,
                                  LoadBalancerArn=e['lb_arn']))
    e['lb_dim'] = e['lb_arn'].split(':loadbalancer/', 1)[1]
    elb.create_listener(LoadBalancerArn=e['lb_arn'], Protocol='HTTP', Port=80, DefaultActions=[{
        'Type': 'fixed-response', 'FixedResponseConfig': {
            'StatusCode': '200', 'ContentType': 'text/plain', 'MessageBody': 'ok'}}])

    pairs = [{'key': 'sim2real', 'value': CHECK}]
    e['cluster'] = ecs.create_cluster(clusterName=name, tags=pairs)['cluster']['clusterName']
    ctx.on_cleanup(lambda: _quiet_cleanup(f'cluster {name}', ecs.delete_cluster, cluster=name))
    e['task_def'] = ecs.register_task_definition(
        family=name, networkMode='awsvpc', requiresCompatibilities=['FARGATE'],
        cpu='256', memory='512',
        containerDefinitions=[{'name': 'idle', 'image': _IMAGE, 'essential': True,
                               'command': ['sh', '-c', 'sleep 3600']}],
        tags=pairs)['taskDefinition']['taskDefinitionArn']
    ctx.on_cleanup(lambda: _quiet_cleanup(f'task definition {e["task_def"]}',
                                  _retire_task_definition, ecs=ecs, task_definition=e['task_def']))
    e['service'] = name
    e['resource_id'] = f'service/{name}/{name}'
    return e


def _start_service(ctx, e, desired):
    ecs = ctx.client('ecs')
    ecs.create_service(
        cluster=e['cluster'], serviceName=e['service'], taskDefinition=e['task_def'],
        desiredCount=desired, launchType='FARGATE', tags=[{'key': 'sim2real', 'value': CHECK}],
        networkConfiguration={'awsvpcConfiguration': {
            'subnets': e['subnets'], 'securityGroups': [e['sg']], 'assignPublicIp': 'ENABLED'}})
    ctx.on_cleanup(lambda: _quiet_cleanup(f'service {e["service"]}', ecs.delete_service,
                                  cluster=e['cluster'], service=e['service'], force=True))


def _http_ready(ctx, e):
    """The ALB's data plane answers before any metric is relied on; a listener that never serves
    means nothing downstream can be graded, and says so."""
    elb = ctx.client('elbv2')
    elb.get_waiter('load_balancer_available').wait(LoadBalancerArns=[e['lb_arn']],
                                                   WaiterConfig={'Delay': 2, 'MaxAttempts': 300})
    url = ctx.endpoint_url(e['dns'], scheme='http') + '/'

    def probe():
        try:
            with urllib.request.urlopen(url, timeout=10) as resp:
                return resp.status, resp.read().decode()
        except (urllib.error.URLError, http.client.HTTPException, ConnectionError, TimeoutError) as exc:  # DNS propagation; reported on timeout
            return type(exc).__name__, str(exc)

    try:
        _poll_until(probe, lambda r: r == (200, 'ok'), timeout_s=_HTTP_READY_S, interval_s=10.0,
                    description=f'GET {url} answering 200 "ok"')
    except AssertionError as exc:
        raise AssertionError(f'DATAPLANE_UNIMPLEMENTED: the ALB listener never served: {exc}')
    return url


def _counts(ctx, e):
    described = ctx.client('ecs').describe_services(cluster=e['cluster'],
                                                    services=[e['service']])['services']
    assert len(described) == 1, f'DescribeServices returned {described!r}'
    return described[0]['desiredCount'], described[0]['runningCount']


def _wait_running(ctx, e, want, what):
    ecs = ctx.client('ecs')
    try:
        return _poll_until(lambda: _counts(ctx, e)[1], lambda r: r >= want, timeout_s=_RUNNING_S,
                           interval_s=5.0, description=what)
    except AssertionError as exc:
        arns = ecs.list_tasks(cluster=e['cluster'], desiredStatus='STOPPED')['taskArns'][:10]
        reasons = [t.get('stoppedReason') for t in ecs.describe_tasks(
            cluster=e['cluster'], tasks=arns)['tasks']] if arns else []
        raise AssertionError(f'{exc}; stopped task reasons: {reasons!r}')


def _register(ctx, e, lo, hi, **extra):
    aas = ctx.client('application-autoscaling')
    aas.register_scalable_target(ServiceNamespace=_NS, ResourceId=e['resource_id'],
                                 ScalableDimension=_DIM, MinCapacity=lo, MaxCapacity=hi,
                                 Tags={'sim2real': CHECK}, **extra)
    ctx.on_cleanup(lambda: _quiet_cleanup(f'scalable target {e["resource_id"]}',
                                  aas.deregister_scalable_target, ServiceNamespace=_NS,
                                  ResourceId=e['resource_id'], ScalableDimension=_DIM))


def _step_policy(ctx, e, name, adjustment, cooldown, upper=False):
    aas = ctx.client('application-autoscaling')
    bound = {'MetricIntervalUpperBound': 0.0} if upper else {'MetricIntervalLowerBound': 0.0}
    arn = aas.put_scaling_policy(
        ServiceNamespace=_NS, ResourceId=e['resource_id'], ScalableDimension=_DIM,
        PolicyName=name, PolicyType='StepScaling',
        StepScalingPolicyConfiguration={
            'AdjustmentType': 'ChangeInCapacity', 'Cooldown': cooldown,
            'MetricAggregationType': 'Maximum',
            'StepAdjustments': [dict(bound, ScalingAdjustment=adjustment)]},
    )['PolicyARN']
    ctx.on_cleanup(lambda: _quiet_cleanup(f'policy {name}', aas.delete_scaling_policy,
                                  ServiceNamespace=_NS, ResourceId=e['resource_id'],
                                  ScalableDimension=_DIM, PolicyName=name))
    return arn


def _request_alarm(ctx, e, name, policy_arn, threshold, op, missing='notBreaching'):
    """An alarm on the ALB's own per-request series; nothing in this check publishes it.

    HTTP_Fixed_Response_Count, not RequestCount: an ALB whose listener answers with a
    fixed-response action and has no target group emits HTTP_Fixed_Response_Count and no
    RequestCount, so a RequestCount alarm would stay OK on notBreaching."""
    cw = ctx.client('cloudwatch')
    cw.put_metric_alarm(
        AlarmName=name, Namespace='AWS/ApplicationELB', MetricName='HTTP_Fixed_Response_Count',
        Dimensions=[{'Name': 'LoadBalancer', 'Value': e['lb_dim']}], Statistic='Sum', Period=60,
        EvaluationPeriods=1, Threshold=threshold, ComparisonOperator=op,
        TreatMissingData=missing, AlarmActions=[policy_arn],
        Tags=[{'Key': 'sim2real', 'Value': CHECK}])
    ctx.on_cleanup(lambda: _quiet_cleanup(f'alarm {name}', cw.delete_alarms, AlarmNames=[name]))


def _state(ctx, name):
    return ctx.client('cloudwatch').describe_alarms(
        AlarmNames=[name])['MetricAlarms'][0]['StateValue']


def _transitions(ctx, name):
    items = ctx.client('cloudwatch').describe_alarm_history(
        AlarmName=name, HistoryItemType='StateUpdate', MaxRecords=100)['AlarmHistoryItems']
    return [json.loads(i['HistoryData']) for i in items]


def _activities(ctx, e):
    aas = ctx.client('application-autoscaling')
    out, token = [], None
    while True:
        kwargs = {'ServiceNamespace': _NS, 'ResourceId': e['resource_id'],
                  'ScalableDimension': _DIM}
        if token:
            kwargs['NextToken'] = token
        page = aas.describe_scaling_activities(**kwargs)
        out.extend(page['ScalingActivities'])
        token = page.get('NextToken')
        if not token:
            return out


def _activity_to(ctx, e, count, *, done=True):
    """The activity that set desiredCount to `count`, once it exists (and, if `done`, finished)."""
    want = f'Setting desired count to {count}.'

    def probe():
        acts = [a for a in _activities(ctx, e) if a.get('Description') == want]
        return [a for a in acts if not done or a.get('EndTime')]

    return _poll_until(probe, bool, timeout_s=180, interval_s=10.0,
                       description=f'a scaling activity "{want}"' + (' that ended' if done else ''))


def _release(ctx, e, alarms):
    """In-body teardown, under the check's budget rather than the 60 s cleanup budget: an ALB's
    and a Fargate task's ENIs outlive the resource, and the VPC cannot go until they do."""
    aas, cw, ec2 = (ctx.client('application-autoscaling'), ctx.client('cloudwatch'),
                    ctx.client('ec2'))
    ecs, elb = ctx.client('ecs'), ctx.client('elbv2')
    _quiet(f'scalable target {e["resource_id"]}', aas.deregister_scalable_target,
           ServiceNamespace=_NS, ResourceId=e['resource_id'], ScalableDimension=_DIM)
    _quiet(f'alarms {alarms}', cw.delete_alarms, AlarmNames=alarms)
    _quiet(f'service {e["service"]} scale to 0', ecs.update_service, cluster=e['cluster'],
           service=e['service'], desiredCount=0)
    _quiet(f'service {e["service"]}', ecs.delete_service, cluster=e['cluster'],
           service=e['service'], force=True)
    _quiet(f'load balancer {e["lb_arn"]}', elb.delete_load_balancer, LoadBalancerArn=e['lb_arn'])
    deadline = time.monotonic() + 480
    while time.monotonic() < deadline:
        if not ec2.describe_network_interfaces(
                Filters=[{'Name': 'vpc-id', 'Values': [e['vpc']]}])['NetworkInterfaces']:
            break
        time.sleep(10)
    else:
        print(f'ENIs still present in {e["vpc"]} after 480s')
    _quiet(f'cluster {e["cluster"]}', ecs.delete_cluster, cluster=e['cluster'])
    _quiet(f'security group {e["sg"]}', ec2.delete_security_group, GroupId=e['sg'])
    for assoc in e['assocs']:
        _quiet(f'rt association {assoc}', ec2.disassociate_route_table, AssociationId=assoc)
    for sn in e['subnets']:
        _quiet(f'subnet {sn}', ec2.delete_subnet, SubnetId=sn)
    _quiet(f'route table {e["rt"]}', ec2.delete_route_table, RouteTableId=e['rt'])
    _quiet(f'igw attachment {e["igw"]}', ec2.detach_internet_gateway,
           InternetGatewayId=e['igw'], VpcId=e['vpc'])
    _quiet(f'igw {e["igw"]}', ec2.delete_internet_gateway, InternetGatewayId=e['igw'])
    _quiet(f'vpc {e["vpc"]}', ec2.delete_vpc, VpcId=e['vpc'])
    _quiet(f'task definition {e["task_def"]}', ecs.deregister_task_definition,
           taskDefinition=e['task_def'])


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/AlarmThatSendsEmail.html
@tags('axis:happy-path', 'cap:c4', 'concern:metrics', 'concern:data-plane', 'concern:e2e',
      'dp:endpoint', 'plane:data',
      "timing:real-time")
def run(ctx) -> None:
    """Real HTTP traffic through an ALB drives the ALB's OWN HTTP_Fixed_Response_Count series over a
    CloudWatch alarm threshold, the alarm transitions OK -> ALARM citing the datapoints that
    crossed, and the step policy behind it scales a Fargate service out by exactly its step.
    """
    base = ctx.unique_name('sim2real-mda-')
    e = _estate(ctx, base)
    _start_service(ctx, e, _START_COUNT)
    url = _http_ready(ctx, e)
    _wait_running(ctx, e, _START_COUNT, f'{base!r} reaching runningCount {_START_COUNT}')

    _register(ctx, e, _MIN_CAPACITY, _MAX_CAPACITY)
    policy = f'{base}-out'
    policy_arn = _step_policy(ctx, e, policy, _STEP, _COOLDOWN)
    alarm = f'{base}-requests-high'
    _request_alarm(ctx, e, alarm, policy_arn, _THRESHOLD, 'GreaterThanThreshold')

    traffic = _Traffic(url)
    ctx.on_cleanup(traffic.stop)
    traffic.start()
    _poll_until(lambda: _state(ctx, alarm), lambda s: s == 'OK', timeout_s=_ALARM_S,
                interval_s=10.0, description=f'{alarm!r} settling in OK under trickle traffic')
    assert _counts(ctx, e)[0] == _START_COUNT, 'capacity moved before the threshold was crossed'

    traffic.rps = _BURST_RPS
    _poll_until(lambda: _state(ctx, alarm), lambda s: s == 'ALARM', timeout_s=_ALARM_S,
                interval_s=10.0,
                description=f'{alarm!r} entering ALARM under ~{_BURST_RPS * 60:.0f} requests/min '
                            f'(served {traffic.ok}, last errors {traffic.errors!r})')
    assert traffic.ok > _THRESHOLD, (
        f'DATAPLANE_UNIMPLEMENTED: only {traffic.ok} requests were answered 200 by the listener '
        f'(errors {traffic.errors!r}), too few to have crossed {_THRESHOLD}/min')

    crossed = [t for t in _transitions(ctx, alarm)
               if t['oldState']['stateValue'] == 'OK' and t['newState']['stateValue'] == 'ALARM']
    assert crossed, f'no OK -> ALARM transition in the history of {alarm!r}: ' \
                    f'{_transitions(ctx, alarm)!r}'
    reason = crossed[0]['newState']['stateReason']
    assert reason.startswith('Threshold Crossed') and 'datapoint' in reason, (
        f'the OK -> ALARM reason {reason!r} does not cite the datapoints that crossed')
    recent = crossed[0]['newState'].get('stateReasonData', {}).get('recentDatapoints') or []
    assert recent and all(v > _THRESHOLD for v in recent), (
        f'the transition cites recentDatapoints {recent!r}; each must exceed {_THRESHOLD}')

    desired = _poll_until(lambda: _counts(ctx, e)[0], lambda d: d > _START_COUNT,
                          timeout_s=_SCALE_OUT_S, interval_s=10.0,
                          description='desiredCount rising after the HTTP_Fixed_Response_Count alarm fired')
    assert desired == _START_COUNT + _STEP, (
        f'desiredCount became {desired}; a ChangeInCapacity step of {_STEP} from {_START_COUNT} '
        f'inside a {_COOLDOWN}s cooldown has exactly one correct result, {_START_COUNT + _STEP}')
    _wait_running(ctx, e, desired, f'runningCount following desiredCount to {desired}')
    act = _activity_to(ctx, e, desired)[0]
    assert act['StatusCode'] == 'Successful', f'scale-out activity ended {act["StatusCode"]!r}'
    assert alarm in act['Cause'] and policy in act['Cause'], (
        f'the scale-out activity cause {act["Cause"]!r} does not name {alarm!r} and {policy!r}')

    cw = ctx.client('cloudwatch')
    series = cw.get_metric_statistics(
        Namespace='AWS/ApplicationELB', MetricName='HTTP_Fixed_Response_Count',
        Dimensions=[{'Name': 'LoadBalancer', 'Value': e['lb_dim']}],
        StartTime=_utcnow() - datetime.timedelta(minutes=30),
        EndTime=_utcnow() + datetime.timedelta(minutes=1),
        Period=60, Statistics=['Sum'])['Datapoints']
    assert any(d['Sum'] > _THRESHOLD for d in series), (
        f'the ALB HTTP_Fixed_Response_Count series holds no minute above {_THRESHOLD}: '
        f'{sorted((d["Timestamp"].isoformat(), d["Sum"]) for d in series)!r}')

    traffic.stop()
    _release(ctx, e, [alarm])


if __name__ == '__main__':
    from fidelity_tests_runner import main

    main(run)


def _retire_task_definition(ecs, task_definition: str) -> None:
    """Deregister a task definition revision, then delete it: a deregistered revision stays
    INACTIVE until DeleteTaskDefinitions removes it. An already-deleted revision is fine; any
    other failure raises."""
    from botocore.exceptions import ClientError

    try:
        described = ecs.describe_task_definition(taskDefinition=task_definition)["taskDefinition"]
    except ClientError as exc:
        if "Unable to describe task definition" in exc.response["Error"].get("Message", ""):
            return
        raise
    arn = described["taskDefinitionArn"]
    if described["status"] == "DELETE_IN_PROGRESS":
        return
    if described["status"] == "ACTIVE":
        ecs.deregister_task_definition(taskDefinition=arn)
    failures = ecs.delete_task_definitions(taskDefinitions=[arn]).get("failures", [])
    if failures:
        raise RuntimeError(f"task definition {arn} teardown failed: {failures}")


