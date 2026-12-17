"""deploy-ecs-3-cdk-fargate-service-l2-defaults-reach-the-api-and-the-task-serves."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "deploy-ecs-3-cdk-fargate-service-l2-defaults-reach-the-api-and-the-task-serves"
GROUP = "deploy-cdk-ecs-fargate"
SERVICES = ["ecs", "logs"]

_IMAGE = "public.ecr.aws/docker/library/busybox:stable"
_ONESHOT_EXIT = 7

# Declared budgets. Their sum stays under the 2700 s per-check ceiling.
_SYNTH_TIMEOUT_S = 300.0
_CREATE_TIMEOUT_S = 900.0
_LOG_TIMEOUT_S = 180.0
_HTTP_TIMEOUT_S = 180.0
_DELETE_TIMEOUT_S = 900.0

_APP = r'''
import aws_cdk as cdk
from aws_cdk import aws_ec2 as ec2
from aws_cdk import aws_ecs as ecs
from aws_cdk import aws_logs as logs

app = cdk.App()
c = app.node.try_get_context
AZS = c("azs").split(",")
NONCE = c("nonce")


class Stack(cdk.Stack):
    @property
    def availability_zones(self):
        # Derived by the check from describe_availability_zones, never Fn::GetAZs guessing.
        return AZS


stack = Stack(app, c("stack_name"), synthesizer=cdk.BootstraplessSynthesizer())
vpc = ec2.Vpc(
    stack, "Vpc", max_azs=2, nat_gateways=0,
    ip_addresses=ec2.IpAddresses.cidr("10.62.0.0/16"),
    subnet_configuration=[ec2.SubnetConfiguration(
        name="public", subnet_type=ec2.SubnetType.PUBLIC, cidr_mask=24)],
)
cluster = ecs.Cluster(stack, "Cluster", vpc=vpc)
log_group = logs.LogGroup(stack, "TaskLogs", retention=logs.RetentionDays.ONE_DAY,
                          removal_policy=cdk.RemovalPolicy.DESTROY)
task_def = ecs.FargateTaskDefinition(stack, "TaskDef")
image = ecs.ContainerImage.from_registry(c("image"))
task_def.add_container(
    "web", image=image, entry_point=["sh", "-c"],
    command=['echo "WEB-START $NONCE"; mkdir -p /www; echo "$NONCE" > /www/index.html; '
             'exec httpd -f -v -p 80 -h /www'],
    environment={"NONCE": NONCE},
    logging=ecs.LogDrivers.aws_logs(stream_prefix="app", log_group=log_group),
    port_mappings=[ecs.PortMapping(container_port=80)],
)
task_def.add_container(
    "oneshot", image=image, essential=False, entry_point=["sh", "-c"],
    command=['echo "ONESHOT $NONCE"; exit ' + c("oneshot_exit")],
    environment={"NONCE": NONCE},
    logging=ecs.LogDrivers.aws_logs(stream_prefix="app", log_group=log_group),
)
service = ecs.FargateService(stack, "Service", cluster=cluster, task_definition=task_def,
                             assign_public_ip=True)
for cidr in c("client_cidrs").split(","):
    service.connections.allow_from(ec2.Peer.ipv4(cidr), ec2.Port.tcp(80))
cdk.CfnOutput(stack, "ClusterName", value=cluster.cluster_name)
cdk.CfnOutput(stack, "ServiceName", value=service.service_name)
cdk.CfnOutput(stack, "LogGroupName", value=log_group.log_group_name)
cdk.CfnOutput(stack, "ExecutionRoleArn", value=task_def.execution_role.role_arn)
cdk.CfnOutput(stack, "TaskDefinitionArn", value=task_def.task_definition_arn)
cdk.CfnOutput(stack, "VpcId", value=vpc.vpc_id)
app.synth()
'''


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:data-plane", "concern:e2e",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """CDK FargateService L2 defaults (50/200 deployment, ECS controller, LATEST platform) reach
    DescribeServices, the task logs and serves this run's nonce over HTTP, and DeleteStack stops the task
    and deletes the service before the cluster, leaving no log group or execution role.
    """
    require_tools("cdk", "node")
    ctx.verify_account_safety()

    cfn = ctx.client("cloudformation")
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    azs = _two_fargate_zones(ec2)
    # The task's port admits only the runner's egress (ctx.ingress_cidrs()), never the internet.
    client_cidrs = ctx.ingress_cidrs()
    stack = ctx.unique_name("sim2real-cdkecs3-")
    nonce = ctx.unique_name("nonce-")

    # ---- synth locally, read the template the L2s produced ------------------------------------
    template = _synth(ctx, stack, {
        "stack_name": stack, "azs": ",".join(azs), "nonce": nonce, "image": _IMAGE,
        "client_cidrs": ",".join(client_cidrs), "oneshot_exit": str(_ONESHOT_EXIT),
    })
    assert "Parameters" not in template and "Rules" not in template, (
        f"the bootstrapless synth still emitted Parameters/Rules {sorted(template)!r} — a deploy "
        f"without `cdk bootstrap` would fail on the BootstrapVersion check"
    )
    services = [r for r in template["Resources"].values() if r["Type"] == "AWS::ECS::Service"]
    assert len(services) == 1, f"expected one AWS::ECS::Service in the template, got {len(services)}"
    svc_props = services[0]["Properties"]
    dc = svc_props.get("DeploymentConfiguration", {})
    assert (dc.get("MinimumHealthyPercent"), dc.get("MaximumPercent")) == (50, 200), (
        f"the FargateService L2 synthesised DeploymentConfiguration {dc!r}; this check is pinned to "
        f"the measured CDK default min=50/max=200"
    )
    assert "DeploymentController" not in svc_props and "PlatformVersion" not in svc_props, (
        f"the L2 now synthesises DeploymentController/PlatformVersion explicitly: {svc_props!r}"
    )
    body = json.dumps(template, separators=(",", ":"))

    # ---- deploy with plain CloudFormation ------------------------------------------------------
    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=body, Capabilities=["CAPABILITY_IAM"],
        TimeoutInMinutes=int(_CREATE_TIMEOUT_S // 60), OnFailure="DELETE",
        Tags=[{"Key": "sim2real", "Value": CHECK[:200]}],
    )["StackId"]
    ctx.on_cleanup(lambda: _delete_stack_net(cfn, stack_id))
    status = _wait_stack(cfn, stack_id, "CREATE_COMPLETE", _CREATE_TIMEOUT_S)
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} ended in {status!r}, expected CREATE_COMPLETE; failed events: "
        f"{_failed_events(cfn, stack_id)!r}"
    )
    out = {o["OutputKey"]: o["OutputValue"]
           for o in cfn.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])}
    for key in ("ClusterName", "ServiceName", "LogGroupName", "ExecutionRoleArn",
                "TaskDefinitionArn", "VpcId"):
        assert key in out, f"stack outputs {sorted(out)!r} are missing {key!r}"
    cluster, service_name, group = out["ClusterName"], out["ServiceName"], out["LogGroupName"]

    # ---- 1. L2-injected (and API-defaulted) properties on the LIVE service --------------------
    described = ecs.describe_services(cluster=cluster, services=[service_name])
    assert described["failures"] == [], f"DescribeServices failures: {described['failures']!r}"
    svc = described["services"][0]
    live_dc = svc["deploymentConfiguration"]
    assert (live_dc.get("minimumHealthyPercent"), live_dc.get("maximumPercent")) == (50, 200), (
        f"live deploymentConfiguration is {live_dc!r}; the template carried min=50/max=200, so the "
        f"L2's values did not reach the service (100/200 would be ECS's own default)"
    )
    assert svc.get("deploymentController", {}).get("type") == "ECS", (
        f"deploymentController is {svc.get('deploymentController')!r}, expected type 'ECS'"
    )
    assert svc.get("platformVersion") == "LATEST", (
        f"service platformVersion is {svc.get('platformVersion')!r}, expected 'LATEST'"
    )
    assert svc.get("launchType") == "FARGATE", f"launchType is {svc.get('launchType')!r}"
    awsvpc = svc["networkConfiguration"]["awsvpcConfiguration"]
    assert awsvpc.get("assignPublicIp") == "ENABLED", (
        f"service awsvpcConfiguration.assignPublicIp is {awsvpc.get('assignPublicIp')!r}, "
        f"expected 'ENABLED'"
    )
    assert (svc["status"], svc["desiredCount"], svc["runningCount"]) == ("ACTIVE", 1, 1), (
        f"service status/desired/running is {(svc['status'], svc['desiredCount'], svc['runningCount'])!r}"
        f" after CREATE_COMPLETE, expected ('ACTIVE', 1, 1)"
    )
    assert svc["taskDefinition"] == out["TaskDefinitionArn"], (
        f"service runs {svc['taskDefinition']!r}, the stack registered {out['TaskDefinitionArn']!r}"
    )

    exec_role_arn = out["ExecutionRoleArn"]
    td = ecs.describe_task_definition(taskDefinition=out["TaskDefinitionArn"])["taskDefinition"]
    assert td.get("executionRoleArn") == exec_role_arn, (
        f"task definition executionRoleArn {td.get('executionRoleArn')!r} != stack output "
        f"{exec_role_arn!r}"
    )
    role = iam.get_role(RoleName=exec_role_arn.rsplit("/", 1)[-1])["Role"]
    principals = [s.get("Principal", {}).get("Service")
                  for s in role["AssumeRolePolicyDocument"]["Statement"]
                  if s.get("Effect") == "Allow" and s.get("Action") == "sts:AssumeRole"]
    assert principals == ["ecs-tasks.amazonaws.com"], (
        f"execution role trust policy grants sts:AssumeRole to {principals!r}, expected exactly "
        f"['ecs-tasks.amazonaws.com']"
    )

    # ---- 2. the task actually RUNS ------------------------------------------------------------
    task_arns = ecs.list_tasks(cluster=cluster, serviceName=service_name,
                               desiredStatus="RUNNING")["taskArns"]
    assert len(task_arns) == 1, f"service has {len(task_arns)} RUNNING tasks, expected 1"
    task_arn = task_arns[0]
    task_id = task_arn.rsplit("/", 1)[-1]
    task = _await_oneshot_stopped(ecs, cluster, task_arn, timeout_s=_LOG_TIMEOUT_S)
    assert task["lastStatus"] == "RUNNING", f"task lastStatus is {task['lastStatus']!r}"
    assert re.fullmatch(r"\d+\.\d+\.\d+", task.get("platformVersion", "")), (
        f"task platformVersion {task.get('platformVersion')!r} — LATEST must resolve to a concrete "
        f"Fargate version on the task"
    )
    containers = {c["name"]: c for c in task["containers"]}
    assert containers["web"]["lastStatus"] == "RUNNING" and "exitCode" not in containers["web"], (
        f"essential container 'web' is {containers['web']!r}, expected RUNNING with no exitCode"
    )
    assert containers["oneshot"]["lastStatus"] == "STOPPED", (
        f"non-essential container 'oneshot' is {containers['oneshot']['lastStatus']!r}"
    )
    assert containers["oneshot"].get("exitCode") == _ONESHOT_EXIT, (
        f"'oneshot' exitCode is {containers['oneshot'].get('exitCode')!r}, its command ran "
        f"`exit {_ONESHOT_EXIT}`"
    )

    web_lines = _await_log(logs, group, f"app/web/{task_id}", f"WEB-START {nonce}", _LOG_TIMEOUT_S)
    assert f"WEB-START {nonce}" in web_lines, f"web stream lines: {web_lines[:10]!r}"
    one_lines = _await_log(logs, group, f"app/oneshot/{task_id}", f"ONESHOT {nonce}",
                           _LOG_TIMEOUT_S)
    assert one_lines == [f"ONESHOT {nonce}"], (
        f"oneshot stream carried {one_lines!r}, expected exactly ['ONESHOT {nonce}']"
    )

    attach = {d["name"]: d["value"] for a in task["attachments"]
              if a["type"] == "ElasticNetworkInterface" for d in a["details"]}
    eni = attach.get("networkInterfaceId")
    assert eni, f"task carries no ENI attachment: {task['attachments']!r}"
    eni_desc = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])["NetworkInterfaces"][0]
    public_ip = eni_desc.get("Association", {}).get("PublicIp")
    assert public_ip, (
        f"task ENI {eni} has no public IP association although assignPublicIp is ENABLED: "
        f"{eni_desc.get('Association')!r}"
    )
    assert eni_desc["VpcId"] == out["VpcId"], f"task ENI is in {eni_desc['VpcId']!r}"
    status_code, served = _http_until(ctx.endpoint_url(public_ip, scheme="http") + "/",
                                      _HTTP_TIMEOUT_S)
    assert (status_code, served.strip()) == (200, nonce.encode()), (
        f"GET http://{public_ip}/ returned {status_code} {served[:200]!r}, expected 200 and this "
        f"run's nonce {nonce!r} served by the deployed busybox httpd"
    )

    # ---- 3. DeleteStack: drained, ordered, complete -------------------------------------------
    cluster_arn = ecs.describe_clusters(clusters=[cluster])["clusters"][0]["clusterArn"]
    cfn.delete_stack(StackName=stack_id)
    stopped_task = None
    deadline = time.monotonic() + _DELETE_TIMEOUT_S
    status = "never read"
    while time.monotonic() < deadline:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if stopped_task is None:
            try:
                t = ecs.describe_tasks(cluster=cluster_arn, tasks=[task_arn])["tasks"]
                if t and t[0]["lastStatus"] == "STOPPED":
                    stopped_task = t[0]
            except ClientError:
                pass  # the cluster may already be gone; the ordering assertions below decide
        if status in ("DELETE_COMPLETE", "DELETE_FAILED"):
            break
        time.sleep(5.0)
    assert status == "DELETE_COMPLETE", (
        f"stack ended in {status!r}, expected DELETE_COMPLETE; failed events: "
        f"{_failed_events(cfn, stack_id)!r}"
    )
    assert stopped_task is not None, (
        f"task {task_arn} was never observed STOPPED while the stack was deleting"
    )
    assert stopped_task["desiredStatus"] == "STOPPED", f"{stopped_task['desiredStatus']!r}"
    assert stopped_task.get("stopCode") == "ServiceSchedulerInitiated", (
        f"task stopCode is {stopped_task.get('stopCode')!r}, expected 'ServiceSchedulerInitiated' "
        f"(the service scheduler drained it); stoppedReason {stopped_task.get('stoppedReason')!r}"
    )

    events = _events(cfn, stack_id)
    svc_done = _event_time(events, "AWS::ECS::Service", "DELETE_COMPLETE")
    cluster_start = _event_time(events, "AWS::ECS::Cluster", "DELETE_IN_PROGRESS")
    cluster_done = _event_time(events, "AWS::ECS::Cluster", "DELETE_COMPLETE")
    assert svc_done and cluster_start and cluster_done, (
        f"missing delete events: service DELETE_COMPLETE={svc_done!r}, cluster "
        f"DELETE_IN_PROGRESS={cluster_start!r}, DELETE_COMPLETE={cluster_done!r}"
    )
    assert svc_done <= cluster_start, (
        f"the Cluster delete began at {cluster_start} before the Service delete completed at "
        f"{svc_done} — CloudFormation must delete the dependent Service first"
    )
    assert stopped_task["stoppedAt"] <= cluster_start, (
        f"task stopped at {stopped_task['stoppedAt']} after the Cluster delete began at "
        f"{cluster_start} — the task was not drained first"
    )

    gone = ecs.describe_clusters(clusters=[cluster_arn])
    states = [c["status"] for c in gone["clusters"]]
    assert states == ["INACTIVE"], (
        f"after DELETE_COMPLETE DescribeClusters reports {states!r} "
        f"(failures {gone['failures']!r}), expected ['INACTIVE']"
    )
    assert logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"] == [], (
        f"log group {group!r} (DeletionPolicy: Delete) survived DELETE_COMPLETE"
    )
    role_name = exec_role_arn.rsplit("/", 1)[-1]
    error = _error(lambda: iam.get_role(RoleName=role_name))
    assert error["Code"] == "NoSuchEntity", f"execution role {exec_role_arn!r} survived DELETE_COMPLETE"
    message = error["Message"]
    assert message == f"The role with name {role_name} cannot be found.", (
        f"expected the GetRole not-found message for {role_name!r}, got {message!r}"
    )


def _two_fargate_zones(ec2) -> list[str]:
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"region offers {zones!r}; the VPC needs two available zones"
    return zones[:2]


def _synth(ctx, stack: str, context: dict[str, str]) -> dict:
    work = Path(tempfile.mkdtemp(prefix="sim2real-cdkecs3-"))
    ctx.on_cleanup(lambda: shutil.rmtree(work, ignore_errors=True))
    (work / "app.py").write_text(_APP)
    (work / "cdk.json").write_text(json.dumps({"app": f"{sys.executable} app.py"}))
    cmd = ["cdk", "synth", "--ci", "--quiet", "--no-version-reporting", "--no-color",
           "--no-notices", "--output", str(work / "cdk.out")]
    for k, v in context.items():
        cmd += ["--context", f"{k}={v}"]
    env = ctx.subprocess_env()
    env["JSII_SILENCE_WARNING_DEPRECATED_NODE_VERSION"] = "1"
    r = subprocess.run(cmd, cwd=work, env=env, capture_output=True, text=True,
                       timeout=_SYNTH_TIMEOUT_S)
    assert r.returncode == 0, f"cdk synth exited {r.returncode}: {(r.stdout + r.stderr)[-1500:]!r}"
    path = work / "cdk.out" / f"{stack}.template.json"
    assert path.is_file(), f"cdk synth wrote no {path.name}: {sorted(p.name for p in path.parent.iterdir())!r}"
    return json.loads(path.read_text())


def _wait_stack(cfn, stack_id: str, want: str, timeout_s: float) -> str:
    terminal = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                "DELETE_COMPLETE", "DELETE_FAILED"}
    deadline = time.monotonic() + timeout_s
    status = "never read"
    while time.monotonic() < deadline:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status == want or status in terminal:
            return status
        time.sleep(2.0)
    return status


def _events(cfn, stack_id: str) -> list[dict]:
    out, token = [], None
    while True:
        kw = {"StackName": stack_id, **({"NextToken": token} if token else {})}
        page = cfn.describe_stack_events(**kw)
        out += page["StackEvents"]
        token = page.get("NextToken")
        if not token:
            return out


def _event_time(events: list[dict], rtype: str, status: str) -> datetime | None:
    hits = [e["Timestamp"] for e in events
            if e["ResourceType"] == rtype and e["ResourceStatus"] == status]
    return max(hits) if hits else None


def _failed_events(cfn, stack_id: str) -> list[str]:
    try:
        return [f"{e['LogicalResourceId']}: {e.get('ResourceStatusReason')}"
                for e in _events(cfn, stack_id) if e["ResourceStatus"].endswith("FAILED")][:6]
    except ClientError as exc:
        return [repr(exc)]


def _await_oneshot_stopped(ecs, cluster: str, task_arn: str, timeout_s: float) -> dict:
    deadline = time.monotonic() + timeout_s
    task: dict = {}
    while time.monotonic() < deadline:
        task = ecs.describe_tasks(cluster=cluster, tasks=[task_arn])["tasks"][0]
        oneshot = [c for c in task["containers"] if c["name"] == "oneshot"]
        if oneshot and oneshot[0].get("lastStatus") == "STOPPED":
            return task
        time.sleep(5.0)
    raise AssertionError(f"container 'oneshot' never reached STOPPED within {timeout_s}s: "
                         f"{[(c['name'], c.get('lastStatus')) for c in task.get('containers', [])]!r}")


def _await_log(logs, group: str, stream: str, token: str, timeout_s: float) -> list[str]:
    deadline = time.monotonic() + timeout_s
    lines: list[str] = []
    while time.monotonic() < deadline:
        try:
            lines = [e["message"] for e in logs.get_log_events(
                logGroupName=group, logStreamName=stream, startFromHead=True)["events"]]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if token in lines:
            return lines
        time.sleep(5.0)
    raise AssertionError(f"{token!r} never appeared in {group}/{stream} within {timeout_s}s; "
                         f"lines {lines[:10]!r}")


def _http_until(url: str, timeout_s: float) -> tuple[int, bytes]:
    deadline = time.monotonic() + timeout_s
    last: tuple[int, bytes] = (-1, b"")
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()
        except OSError as exc:  # SG/ENI propagation: connection refused or timed out
            last = (-1, repr(exc).encode())
        time.sleep(5.0)
    return last


def _error(fn) -> dict:
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError("call succeeded but was expected to be refused")


def _delete_stack_net(cfn, stack_id: str) -> None:
    """Failure-path net: issue the delete and confirm it is progressing; never raise."""
    try:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status == "DELETE_COMPLETE":
            return
        cfn.delete_stack(StackName=stack_id)
        status = _wait_stack(cfn, stack_id, "DELETE_COMPLETE", 600.0)
        if status != "DELETE_COMPLETE":
            raise RuntimeError(f"stack {stack_id} is {status!r} after teardown")
    except Exception as exc:  # noqa: BLE001 - re-raised
        raise RuntimeError(f"stack {stack_id}: {exc!r}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
