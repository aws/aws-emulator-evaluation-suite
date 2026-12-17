"""cli-ecr-describe-image-scan-findings-via-cli."""
from __future__ import annotations

import json
import subprocess
import time
import urllib.parse

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "cli-ecr-describe-image-scan-findings-via-cli"
GROUP = "cli-pipeline"
SERVICES = ["cloudwatch", "ecr", "ecs"]


# The local docker daemon pulls the base image (busybox from ECR Public) itself; every
# ECR and ECS call goes to the target.
@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:data-plane", "concern:e2e", "concern:eventing", "dp:api", "dp:native", "plane:data", "resource:account-singleton:ecr-registry-scanning")
def run(ctx) -> None:
    """A scanOnPush image push completes an ECR basic scan (aws CLI
    describe-image-scan-findings reaches COMPLETE), independently corroborated by the
    "ECR Image Scan" event delivered end-to-end to a subscribed SQS queue."""
    require_tools("aws", "docker")

    ctx.client("ecr")
    sqs = ctx.client("sqs")
    events = ctx.client("events")

    repo = _create_ecr_repo(ctx, scan_on_push=True)
    _ensure_basic_scanning(ctx)

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-ecrscan-q-"), tags={"sim2real:managed": "true"}
    )["QueueUrl"]
    ctx.on_cleanup(lambda: sqs.delete_queue(QueueUrl=queue_url))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    rule_name = ctx.unique_name("sim2real-ecrscan-rule-")
    pattern = {"source": ["aws.ecr"], "detail-type": ["ECR Image Scan"]}
    rule_arn = events.put_rule(
        Name=rule_name,
        EventPattern=json.dumps(pattern),
        State="ENABLED",
        Tags=[{"Key": "sim2real:managed", "Value": "true"}],
    )["RuleArn"]
    ctx.on_cleanup(lambda: events.delete_rule(Name=rule_name))

    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "events.amazonaws.com"},
                "Action": "sqs:SendMessage",
                "Resource": queue_arn,
                "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
            }
        ],
    }
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps(policy)})
    events.put_targets(Rule=rule_name, Targets=[{"Id": "sim2real-target", "Arn": queue_arn}])
    ctx.on_cleanup(lambda: events.remove_targets(Rule=rule_name, Ids=["sim2real-target"]))

    # Push only once the rule and its target exist, so the scan's event cannot fire unobserved.
    # The registry host is the one the target published; ctx.endpoint_url keeps it on the target.
    registry = urllib.parse.urlsplit(ctx.endpoint_url(repo["uri"].split("/", 1)[0])).netloc
    _docker_login(ctx, registry)
    _docker_pull_tag_push(ctx, repo["uri"], "v1")

    scan_result = _poll_scan_complete(ctx, repo["name"], "v1", timeout_s=300.0)
    if scan_result is None:
        raise AssertionError(
            "ECR basic image scan did not reach COMPLETE within the poll window; scanning "
            "has no documented completion SLA",
        )
    assert scan_result["imageScanStatus"]["status"] == "COMPLETE", (
        f"expected COMPLETE, got {scan_result['imageScanStatus']}"
    )

    cli_findings = _run_aws(
        ctx,
        "ecr",
        "describe-image-scan-findings",
        "--repository-name",
        repo["name"],
        "--image-id",
        "imageTag=v1",
        timeout_s=30.0,
    )
    assert cli_findings["imageScanStatus"]["status"] == "COMPLETE", (
        f"expected COMPLETE from the CLI, got {cli_findings.get('imageScanStatus')}"
    )
    assert cli_findings["repositoryName"] == repo["name"], (
        f"expected repositoryName {repo['name']!r}, got {cli_findings.get('repositoryName')!r}"
    )

    msg = _poll_sqs_for_scan_event(ctx, queue_url, repo["name"], timeout_s=180.0)
    assert msg is not None, "no ECR Image Scan EventBridge event was delivered to the SQS queue"
    detail = msg["detail"]
    assert detail["repository-name"] == repo["name"], (
        f"expected repository-name {repo['name']!r}, got {detail.get('repository-name')!r}"
    )
    assert detail["scan-status"] == "COMPLETE", f"expected scan-status COMPLETE, got {detail.get('scan-status')!r}"


# =====================================================================

def _run_shell(ctx, command, *, env_extra=None, timeout_s=60.0, check=True, cwd=None):
    ctx.verify_account_safety()
    env = ctx.subprocess_env()
    if env_extra:
        env.update(env_extra)
    result = subprocess.run(
        command,
        shell=isinstance(command, str),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        cwd=cwd,
    )
    if check and result.returncode != 0:
        raise AssertionError(
            f"Command failed (rc={result.returncode}):\n  cmd: {command}\n"
            f"  stderr: {result.stderr[-500:]}"
        )
    return result


def _run_aws(ctx, *args: str, timeout_s=30.0, check=True):
    proc = _run_shell(
        ctx, ["aws", "--output", "json", *args], env_extra={"AWS_PAGER": ""}, timeout_s=timeout_s, check=check
    )
    if not proc.stdout.strip():
        return {}
    try:
        return json.loads(proc.stdout)
    except (json.JSONDecodeError, ValueError):
        return proc.stdout.strip()


def _docker_login(ctx, registry: str) -> None:
    cmd = f"aws ecr get-login-password --region {ctx.region} | docker login --username AWS --password-stdin {registry}"
    _run_shell(ctx, cmd, timeout_s=30.0)


def _docker_pull_tag_push(ctx, repo_uri: str, tag: str, source_image="public.ecr.aws/docker/library/busybox:latest") -> str:
    host, path = repo_uri.split("/", 1)
    dest = f"{urllib.parse.urlsplit(ctx.endpoint_url(host)).netloc}/{path}:{tag}"
    _run_shell(ctx, ["docker", "pull", source_image], timeout_s=180.0)
    _run_shell(ctx, ["docker", "tag", source_image, dest], timeout_s=30.0)
    _run_shell(ctx, ["docker", "push", dest], timeout_s=180.0)
    return dest


def _create_ecr_repo(ctx, scan_on_push: bool = False) -> dict:
    ecr = ctx.client("ecr")
    name = ctx.unique_name("sim2real-ecr-")
    resp = ecr.create_repository(
        repositoryName=name,
        imageScanningConfiguration={"scanOnPush": scan_on_push},
        tags=[{"Key": "sim2real:managed", "Value": "true"}],
    )["repository"]
    ctx.on_cleanup(lambda: ecr.delete_repository(repositoryName=name, force=True))
    return {"name": name, "uri": resp["repositoryUri"], "arn": resp["repositoryArn"]}


def _ensure_basic_scanning(ctx) -> None:
    """The repository-level scanOnPush applies only while the registry uses BASIC scanning
    (ENHANCED ignores it). Switch a registry on any other scan type to BASIC for the run and
    restore its prior configuration on cleanup."""
    ecr = ctx.client("ecr")
    prior = ecr.get_registry_scanning_configuration()["scanningConfiguration"]
    if prior["scanType"] == "BASIC":
        return
    ctx.on_cleanup(
        lambda: ecr.put_registry_scanning_configuration(scanType=prior["scanType"], rules=prior.get("rules", []))
    )
    ecr.put_registry_scanning_configuration(scanType="BASIC", rules=[])


def _poll_scan_complete(ctx, repo_name: str, tag: str, timeout_s: float = 300.0):
    ecr = ctx.client("ecr")
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            resp = ecr.describe_image_scan_findings(repositoryName=repo_name, imageId={"imageTag": tag})
        except ecr.exceptions.ScanNotFoundException:
            time.sleep(2)
            continue
        status = resp["imageScanStatus"]["status"]
        if status == "COMPLETE":
            return resp
        if status == "FAILED":
            raise AssertionError(f"ECR image scan FAILED: {resp['imageScanStatus']}")
        time.sleep(2)
    return None


def _poll_sqs_for_scan_event(ctx, queue_url: str, repo_name: str, timeout_s: float = 180.0):
    sqs = ctx.client("sqs")
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        resp = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=5, WaitTimeSeconds=5)
        for m in resp.get("Messages", []):
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])
            try:
                body = json.loads(m["Body"])
            except (json.JSONDecodeError, ValueError):
                continue
            if body.get("detail", {}).get("repository-name") == repo_name:
                return body
    return None


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
