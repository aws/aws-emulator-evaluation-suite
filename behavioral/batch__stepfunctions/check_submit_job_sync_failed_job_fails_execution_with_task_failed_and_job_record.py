"""submit-job-sync-failed-job-fails-execution-with-task-failed-and-job-record."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import re
import struct
import tarfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "submit-job-sync-failed-job-fails-execution-with-task-failed-and-job-record"
GROUP = "error-propagation"
SERVICES = ["batch", "stepfunctions"]

# The compute environment, two Fargate jobs and the executions waiting on them fit this budget.
_BUDGET_S = 1500
_TAG = {"sim2real": "batch__stepfunctions"}
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# Members of the DescribeJobs-shaped record every ended container job carries.
_REQUIRED = {"Attempts", "Container", "CreatedAt", "JobArn", "JobDefinition", "JobId", "JobName",
             "JobQueue", "Status", "StatusReason", "StoppedAt"}

_TASK_EXEC_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_BATCH_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "batch.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_STATES_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
# What a Fargate compute environment's service role needs to run tasks in the check's subnets.
_BATCH_ACTIONS = [
    "ec2:DescribeAccountAttributes", "ec2:DescribeSubnets", "ec2:DescribeSecurityGroups",
    "ecs:CreateCluster", "ecs:DeleteCluster", "ecs:DescribeClusters", "ecs:ListClusters",
    "ecs:UpdateCluster", "ecs:RegisterTaskDefinition", "ecs:DeregisterTaskDefinition",
    "ecs:DescribeTaskDefinition", "ecs:ListTaskDefinitions", "ecs:ListTaskDefinitionFamilies",
    "ecs:RunTask", "ecs:StopTask", "ecs:DescribeTasks", "ecs:ListTasks",
    "ecs:ListAccountSettings", "ecs:DescribeContainerInstances", "ecs:ListContainerInstances",
    "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
    "logs:DescribeLogGroups", "iam:GetRole",
]


def _elf_exit(code: int) -> bytes:
    """A static x86-64 Linux executable whose only act is exit(code)."""
    text = b"\xbf" + struct.pack("<I", code) + b"\xb8\x3c\x00\x00\x00\x0f\x05"
    base, size = 0x400000, 64 + 56 + len(text)
    header = (
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9
        + struct.pack("<HHIQQQIHHHHHH", 2, 0x3E, 1, base + 120, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    )
    program = struct.pack("<IIQQQQQQ", 1, 5, 0, base, base, size, size, 0x1000)
    return header + program + text


def _layer(files: dict[str, bytes]) -> tuple[bytes, bytes]:
    """(uncompressed tar, gzip of it) holding each file as an executable at the root."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, body in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(body), 0o755, 0
            tar.addfile(info, io.BytesIO(body))
    raw = buf.getvalue()
    return raw, gzip.compress(raw, mtime=0)


def _blob(ecr, repo: str, data: bytes) -> str:
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(repositoryName=repo, uploadId=upload, partFirstByte=0,
                          partLastByte=len(data) - 1, layerPartBlob=data)
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[digest])
    return digest


def _push_image(ecr, repo: str, fail_code: int) -> str:
    """Push a one-layer image holding /ok (exit 0) and /bad (exit fail_code); returns its digest."""
    raw, packed = _layer({"ok": _elf_exit(0), "bad": _elf_exit(fail_code)})
    layer_digest = _blob(ecr, repo, packed)
    config = json.dumps({
        "architecture": "amd64", "os": "linux", "config": {"Cmd": ["/ok"]},
        "rootfs": {"type": "layers", "diff_ids": ["sha256:" + hashlib.sha256(raw).hexdigest()]},
    }).encode()
    config_digest = _blob(ecr, repo, config)
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json",
                   "size": len(config), "digest": config_digest},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    "size": len(packed), "digest": layer_digest}],
    }
    out = ecr.put_image(repositoryName=repo, imageManifest=json.dumps(manifest), imageTag="v1")
    return out["image"]["imageId"]["imageDigest"]


def _ignore(*codes: str):
    """Run a teardown call; only the named not-found codes mean it is already gone."""
    def call(fn):
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return call


def _poll(ctx, read, done, what: str, floor_s: float = 60.0):
    """Read until done(value), backing off from 2 s, within the time the runner leaves."""
    left = ctx.time_left()
    budget = max(floor_s, (left if left is not None else _BUDGET_S) - 30.0)
    deadline = time.monotonic() + budget
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() + delay > deadline:
            raise AssertionError(f"{what} not reached in {budget:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)


def _role(ctx, iam, prefix: str, trust: dict, policy: dict) -> str:
    name = ctx.unique_name(prefix)
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])["Role"]["Arn"]
    gone = _ignore("NoSuchEntity")
    ctx.on_cleanup(lambda: (gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline")),
                            gone(lambda: iam.delete_role(RoleName=name))))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
    assert arn.endswith(f":role/{name}"), f"CreateRole returned the ARN {arn!r} for role {name!r}"
    return arn


def _ce(bat, name):
    found = bat.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
    return found[0] if found else None


def _jq(bat, name):
    found = bat.describe_job_queues(jobQueues=[name])["jobQueues"]
    return found[0] if found else None


def _delete_ce(ctx, bat, name):
    ce = _ce(bat, name)
    if ce is None or ce["status"] == "DELETED":
        return
    _poll(ctx, lambda: _ce(bat, name), lambda c: c is None or c["status"] not in ("CREATING", "UPDATING"),
          f"compute environment {name} settled")
    bat.update_compute_environment(computeEnvironment=name, state="DISABLED")
    _poll(ctx, lambda: _ce(bat, name), lambda c: c is None or c["status"] in ("VALID", "INVALID"),
          f"compute environment {name} disabled")
    bat.delete_compute_environment(computeEnvironment=name)
    _poll(ctx, lambda: _ce(bat, name), lambda c: c is None or c["status"] == "DELETED",
          f"compute environment {name} deleted", floor_s=300.0)


def _delete_jq(ctx, bat, name):
    q = _jq(bat, name)
    if q is None or q["status"] == "DELETED":
        return
    live = [j["jobId"] for s in ("SUBMITTED", "PENDING", "RUNNABLE", "STARTING", "RUNNING")
            for j in bat.list_jobs(jobQueue=name, jobStatus=s)["jobSummaryList"]]
    for job_id in live:
        bat.terminate_job(jobId=job_id, reason="teardown")
    if live:
        _poll(ctx, lambda: bat.describe_jobs(jobs=live)["jobs"],
              lambda js: all(j["status"] in ("SUCCEEDED", "FAILED") for j in js),
              f"jobs {live!r} terminal")
    _poll(ctx, lambda: _jq(bat, name), lambda x: x is None or x["status"] not in ("CREATING", "UPDATING"),
          f"job queue {name} settled")
    bat.update_job_queue(jobQueue=name, state="DISABLED")
    _poll(ctx, lambda: _jq(bat, name), lambda x: x is None or x["status"] in ("VALID", "INVALID"),
          f"job queue {name} disabled")
    bat.delete_job_queue(jobQueue=name)
    _poll(ctx, lambda: _jq(bat, name), lambda x: x is None or x["status"] == "DELETED",
          f"job queue {name} deleted")


def _delete_group(ctx, ec2, group_id):
    """Delete the security group once no network interface of the jobs holds it."""
    _poll(ctx, lambda: ec2.describe_network_interfaces(
        Filters=[{"Name": "group-id", "Values": [group_id]}])["NetworkInterfaces"],
        lambda enis: not enis, f"network interfaces released from {group_id}", floor_s=300.0)
    _ignore("InvalidGroup.NotFound")(lambda: ec2.delete_security_group(GroupId=group_id))


def _delete_task_definitions(ecs, families):
    """Batch registers an ECS task definition per job definition and leaves it ACTIVE."""
    for family in families:
        for arn in ecs.list_task_definitions(familyPrefix=family, status="ACTIVE")["taskDefinitionArns"]:
            ecs.deregister_task_definition(taskDefinition=arn)
        inactive = ecs.list_task_definitions(familyPrefix=family, status="INACTIVE")["taskDefinitionArns"]
        if inactive:
            failures = ecs.delete_task_definitions(taskDefinitions=inactive).get("failures", [])
            assert not failures, f"DeleteTaskDefinitions for {family} failed: {failures!r}"


def _stop_execution(sfn, arn):
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn, error="Teardown")


def _history(sfn, arn):
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [e for page in pages for e in page["events"]]


def _pascal(member: str) -> str:
    return member[:1].upper() + member[1:]


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch:submitJob.sync Task waits for its Fargate job: a job exiting non-zero fails the
    execution with States.TaskFailed and the FAILED job record as cause, while the same job
    exiting 0 succeeds with the SUCCEEDED job record as output.
    """
    iam, ec2, ecr = ctx.client("iam"), ctx.client("ec2"), ctx.client("ecr")
    bat, sfn, logs = ctx.client("batch"), ctx.client("stepfunctions"), ctx.client("logs")
    fail_code = 11 + int(ctx.unique_name("")[-6:], 16) % 100

    repo = ctx.unique_name("sim2real-xsvc-img-")
    repo_arn = ecr.create_repository(repositoryName=repo, tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])["repository"]["repositoryArn"]
    ctx.on_cleanup(lambda: _ignore("RepositoryNotFoundException")(
        lambda: ecr.delete_repository(repositoryName=repo, force=True)))
    repo_uri = ecr.describe_repositories(repositoryNames=[repo])["repositories"][0]["repositoryUri"]
    image = f"{repo_uri}@{_push_image(ecr, repo, fail_code)}"

    log_group = ctx.unique_name("/sim2real-xsvc/batch-")
    logs.create_log_group(logGroupName=log_group, tags=_TAG)
    ctx.on_cleanup(lambda: _ignore("ResourceNotFoundException")(
        lambda: logs.delete_log_group(logGroupName=log_group)))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{log_group}"

    exec_role = _role(ctx, iam, "sim2real-xsvc-jobexec-", _TASK_EXEC_TRUST, {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "ecr:GetAuthorizationToken", "Resource": "*"},
            {"Effect": "Allow", "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
             "Resource": repo_arn},
            {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"{group_arn}:*"},
        ],
    })
    service_role = _role(ctx, iam, "sim2real-xsvc-batchsvc-", _BATCH_TRUST, {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": _BATCH_ACTIONS, "Resource": "*"},
            {"Effect": "Allow", "Action": "ecs:TagResource",
             "Resource": f"arn:aws:ecs:{ctx.region}:{ctx.account}:task/*_Batch_*"},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": exec_role,
             "Condition": {"StringEquals": {"iam:PassedToService": "ecs-tasks.amazonaws.com"}}},
        ],
    })
    rule_arn = f"arn:aws:events:{ctx.region}:{ctx.account}:rule/StepFunctionsGetEventsForBatchJobsRule"
    states_role = _role(ctx, iam, "sim2real-xsvc-sfnbatch-", _STATES_TRUST, {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["batch:SubmitJob", "batch:DescribeJobs",
                                           "batch:TerminateJob"], "Resource": "*"},
            {"Effect": "Allow", "Action": ["events:PutTargets", "events:PutRule",
                                           "events:DescribeRule"], "Resource": rule_arn},
        ],
    })

    net = ctx.network()
    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-jobs-"), Description="sim2real batch jobs",
        VpcId=net.vpc_id, TagSpecifications=[{"ResourceType": "security-group",
                                             "Tags": [{"Key": k, "Value": v} for k, v in _TAG.items()]}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_group(ctx, ec2, group_id))
    assert group_id.startswith("sg-"), f"CreateSecurityGroup returned {group_id!r}"

    families: list[str] = []
    ecs = ctx.client("ecs")
    ctx.on_cleanup(lambda: _delete_task_definitions(ecs, families))
    ce_name = ctx.unique_name("sim2real-xsvc-ce-")
    ce_arn = None
    for attempt in range(8):  # the new service role may not be assumable by Batch yet
        try:
            ce_arn = bat.create_compute_environment(
                computeEnvironmentName=ce_name, type="MANAGED", state="ENABLED",
                serviceRole=service_role, tags=_TAG,
                computeResources={"type": "FARGATE", "maxvCpus": 1,
                                  "subnets": net.subnet_ids[:2], "securityGroupIds": [group_id]},
            )["computeEnvironmentArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ClientException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    ctx.on_cleanup(lambda: _delete_ce(ctx, bat, ce_name))
    assert ce_arn == f"arn:aws:batch:{ctx.region}:{ctx.account}:compute-environment/{ce_name}", (
        f"CreateComputeEnvironment returned {ce_arn!r}")
    ce = _poll(ctx, lambda: _ce(bat, ce_name), lambda c: c and c["status"] in ("VALID", "INVALID"),
               f"compute environment {ce_name} VALID")
    assert ce["status"] == "VALID", f"compute environment ended {ce['status']!r}: {ce.get('statusReason')!r}"

    jq_name = ctx.unique_name("sim2real-xsvc-jq-")
    jq_arn = bat.create_job_queue(jobQueueName=jq_name, state="ENABLED", priority=1, tags=_TAG,
                                  computeEnvironmentOrder=[{"order": 1, "computeEnvironment": ce_arn}])["jobQueueArn"]
    ctx.on_cleanup(lambda: _delete_jq(ctx, bat, jq_name))
    assert jq_arn == f"arn:aws:batch:{ctx.region}:{ctx.account}:job-queue/{jq_name}", (
        f"CreateJobQueue returned {jq_arn!r}")
    _poll(ctx, lambda: _jq(bat, jq_name), lambda q: q and q["status"] == "VALID",
          f"job queue {jq_name} VALID")

    definitions = {}
    for label, command in (("ok", ["/ok"]), ("bad", ["/bad"])):
        jd_name = ctx.unique_name(f"sim2real-xsvc-jd-{label}-")
        jd = bat.register_job_definition(
            jobDefinitionName=jd_name, type="container", platformCapabilities=["FARGATE"], tags=_TAG,
            containerProperties={
                "image": image, "command": command, "executionRoleArn": exec_role,
                "resourceRequirements": [{"type": "VCPU", "value": "0.25"},
                                         {"type": "MEMORY", "value": "512"}],
                "networkConfiguration": {"assignPublicIp": "ENABLED"},
                "logConfiguration": {"logDriver": "awslogs", "options": {
                    "awslogs-group": log_group, "awslogs-region": ctx.region,
                    "awslogs-stream-prefix": label}},
            },
        )
        ctx.on_cleanup(lambda a=jd["jobDefinitionArn"]: bat.deregister_job_definition(jobDefinition=a))
        assert jd["jobDefinitionArn"] == (
            f"arn:aws:batch:{ctx.region}:{ctx.account}:job-definition/{jd_name}:1"), (
            f"RegisterJobDefinition returned {jd['jobDefinitionArn']!r}")
        definitions[label] = jd["jobDefinitionArn"]
        families.append(jd_name)

    definition = {
        "StartAt": "RunJob",
        "States": {"RunJob": {
            "Type": "Task", "Resource": "arn:aws:states:::batch:submitJob.sync",
            "Parameters": {"JobName.$": "$.name", "JobQueue": jq_arn, "JobDefinition.$": "$.definition"},
            "End": True,
        }},
    }
    sm_name = ctx.unique_name("sim2real-xsvc-sm-")
    sm_arn = None
    for attempt in range(8):  # states.amazonaws.com may not be able to assume the new role yet
        try:
            sm_arn = sfn.create_state_machine(name=sm_name, definition=json.dumps(definition),
                                              roleArn=states_role,
                                              tags=[{"key": k, "value": v} for k, v in _TAG.items()])["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    ctx.on_cleanup(lambda: _ignore("StateMachineDoesNotExist")(
        lambda: sfn.delete_state_machine(stateMachineArn=sm_arn)))
    assert sm_arn == f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{sm_name}", (
        f"CreateStateMachine returned {sm_arn!r}")

    runs = {}
    for label in ("ok", "bad"):
        job_name = ctx.unique_name(f"sim2real-xsvc-job-{label}-")
        arn = sfn.start_execution(stateMachineArn=sm_arn,
                                  input=json.dumps({"name": job_name, "definition": definitions[label]}))["executionArn"]
        ctx.on_cleanup(lambda a=arn: _stop_execution(sfn, a))
        runs[label] = (arn, job_name)

    ok = _settle(ctx, sfn, bat, *runs["ok"], definitions["ok"], jq_arn)
    bad = _settle(ctx, sfn, bat, *runs["bad"], definitions["bad"], jq_arn)

    assert ok["execution"]["status"] == "SUCCEEDED", (
        f"the execution whose job exits 0 ended {ok['execution']['status']!r}, "
        f"error {ok['execution'].get('error')!r}")
    assert ok["types"] == ["ExecutionStarted", "TaskStateEntered", "TaskScheduled", "TaskStarted",
                           "TaskSubmitted", "TaskSucceeded", "TaskStateExited",
                           "ExecutionSucceeded"], f"history of the exit-0 execution: {ok['types']!r}"
    record = json.loads(ok["execution"]["output"])
    assert ok["job"]["status"] == "SUCCEEDED", f"DescribeJobs reads the exit-0 job as {ok['job']['status']!r}"
    _assert_record(record, ok["job"], "SUCCEEDED", 0, "the exit-0 execution's output")
    succeeded = ok["events"]["TaskSucceeded"]["taskSucceededEventDetails"]
    assert json.loads(succeeded["output"]) == record, (
        "TaskSucceeded output differs from the execution output: "
        f"{succeeded['output'][:300]!r}")

    assert bad["execution"]["status"] == "FAILED", (
        f"the execution whose job exits {fail_code} ended {bad['execution']['status']!r}")
    assert bad["types"] == ["ExecutionStarted", "TaskStateEntered", "TaskScheduled", "TaskStarted",
                            "TaskSubmitted", "TaskFailed", "ExecutionFailed"], (
        f"history of the failing execution: {bad['types']!r}")
    failed = bad["events"]["TaskFailed"]["taskFailedEventDetails"]
    ended = bad["events"]["ExecutionFailed"]["executionFailedEventDetails"]
    for where, error in (("TaskFailed", failed["error"]), ("ExecutionFailed", ended["error"]),
                         ("DescribeExecution", bad["execution"].get("error"))):
        assert error == "States.TaskFailed", f"{where} error is {error!r}, expected 'States.TaskFailed'"
    assert ended["cause"] == failed["cause"] == bad["execution"].get("cause"), (
        "the TaskFailed, ExecutionFailed and DescribeExecution causes differ")
    assert bad["job"]["status"] == "FAILED", f"DescribeJobs reads the failing job as {bad['job']['status']!r}"
    _assert_record(json.loads(failed["cause"]), bad["job"], "FAILED", fail_code,
                   "the failing execution's cause")
    assert "output" not in bad["execution"], (
        f"the failed execution carries an output: {bad['execution'].get('output')!r}")


def _settle(ctx, sfn, bat, arn, job_name, definition_arn, queue_arn):
    """Wait for an execution to end; return it, its history and the job DescribeJobs reads."""
    execution = _poll(ctx, lambda: sfn.describe_execution(executionArn=arn),
                      lambda d: d["status"] != "RUNNING", f"execution for job {job_name} ended")
    events = _history(sfn, arn)
    by_type = {e["type"]: e for e in events}
    scheduled = by_type["TaskScheduled"]["taskScheduledEventDetails"]
    assert (scheduled["resourceType"], scheduled["resource"]) == ("batch", "submitJob.sync"), (
        f"TaskScheduled names {scheduled['resourceType']!r} {scheduled['resource']!r}")
    sent = json.loads(scheduled["parameters"])
    assert (sent["JobName"], sent["JobQueue"], sent["JobDefinition"]) == (
        job_name, queue_arn, definition_arn), f"TaskScheduled parameters were {sent!r}"
    submitted = json.loads(by_type["TaskSubmitted"]["taskSubmittedEventDetails"]["output"])
    job_id = submitted["JobId"]
    assert _UUID.fullmatch(job_id), f"TaskSubmitted output carries the JobId {job_id!r}"
    assert submitted["JobName"] == job_name, f"TaskSubmitted JobName {submitted['JobName']!r}"
    assert submitted["JobArn"].endswith(f":job/{job_id}"), f"TaskSubmitted JobArn {submitted['JobArn']!r}"
    jobs = bat.describe_jobs(jobs=[job_id])["jobs"]
    assert len(jobs) == 1, f"DescribeJobs for {job_id} returned {len(jobs)} jobs"
    return {"execution": execution, "events": by_type, "types": [e["type"] for e in events],
            "job": jobs[0]}


def _assert_record(record, job, status, exit_code, where):
    """The Task's job record is DescribeJobs' job, its member names in PascalCase."""
    assert set(record) >= _REQUIRED, f"{where} lacks {sorted(_REQUIRED - set(record))!r}"
    assert set(record) == {_pascal(k) for k in job}, (
        f"{where} has the members {sorted(record)!r}; DescribeJobs has {sorted(job)!r}")
    for member in ("jobId", "jobArn", "jobName", "jobQueue", "jobDefinition", "status",
                   "statusReason", "createdAt", "stoppedAt"):
        assert record[_pascal(member)] == job[member], (
            f"{where} {_pascal(member)} is {record[_pascal(member)]!r}; DescribeJobs has {job[member]!r}")
    assert record["Status"] == status, f"{where} Status is {record['Status']!r}, expected {status!r}"
    container, read = record["Container"], job["container"]
    assert set(container) == {_pascal(k) for k in read}, (
        f"{where} Container members {sorted(container)!r}; DescribeJobs has {sorted(read)!r}")
    assert container["ExitCode"] == read["exitCode"] == exit_code, (
        f"{where} Container.ExitCode {container['ExitCode']!r}, DescribeJobs {read['exitCode']!r}, "
        f"the command exits {exit_code}")
    assert (container["Image"], container["Command"]) == (read["image"], read["command"]), (
        f"{where} Container image and command {container['Image']!r} {container['Command']!r}")
    attempts = record["Attempts"]
    assert len(attempts) == len(job["attempts"]) == 1, (
        f"{where} has {len(attempts)} attempts; DescribeJobs has {len(job['attempts'])}")
    assert attempts[0]["Container"]["ExitCode"] == exit_code, (
        f"{where} Attempts[0].Container.ExitCode is {attempts[0]['Container']['ExitCode']!r}")
    assert attempts[0]["Container"]["TaskArn"] == read["taskArn"], (
        f"{where} Attempts[0].Container.TaskArn differs from DescribeJobs container.taskArn")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
