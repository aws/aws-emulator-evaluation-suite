"""optimized-createmodel-task-registers-a-real-sagemaker-model."""
from __future__ import annotations

import base64
import io
import json
import subprocess
import tarfile
import tempfile
import time
import urllib.parse
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "optimized-createmodel-task-registers-a-real-sagemaker-model"
GROUP = "task-integration"
SERVICES = ["sagemaker", "stepfunctions"]

_PROPAGATION_NEEDLES = ("not authorized to perform", "not authorized to assume",
                        "UnrecognizedClientException", "trust relationship policy allows the action")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "dp:native", "plane:data")
def run(ctx) -> None:
    """A Task state whose Resource is arn:aws:states:::sagemaker:createModel registers a real
    SageMaker model: the container image and execution role it passed appear in SageMaker's own
    DescribeModel once the execution reaches SUCCEEDED.
    """
    require_tools("docker")
    iam = ctx.client("iam")
    ecr = ctx.client("ecr")
    sagemaker = ctx.client("sagemaker")
    sfn = ctx.client("stepfunctions")

    repo_uri, repo_arn = _create_repository(ctx, ecr)
    image = _push_image(ctx, ecr, repo_uri)

    model_name = ctx.unique_name("sim2real-xsvc-model-")
    ctx.on_cleanup(_teardown(lambda: sagemaker.delete_model(ModelName=model_name),
                             "ValidationException"))
    model_arn_expect = f"arn:aws:sagemaker:{ctx.region}:{ctx.account}:model/{model_name}"

    model_role_arn = _make_role(ctx, iam, "sagemaker.amazonaws.com", [
        {"Effect": "Allow", "Action": "ecr:GetAuthorizationToken", "Resource": "*"},
        {"Effect": "Allow", "Action": ["ecr:BatchCheckLayerAvailability",
                                      "ecr:GetDownloadUrlForLayer", "ecr:BatchGetImage"],
         "Resource": repo_arn},
    ])
    sfn_role_arn = _make_role(ctx, iam, "states.amazonaws.com", [
        {"Effect": "Allow", "Action": "sagemaker:CreateModel", "Resource": model_arn_expect},
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": model_role_arn,
         "Condition": {"StringEquals": {"iam:PassedToService": "sagemaker.amazonaws.com"}}},
    ])

    definition = json.dumps({
        "StartAt": "CreateModel",
        "States": {"CreateModel": {
            "Type": "Task",
            "Resource": "arn:aws:states:::sagemaker:createModel",
            "Parameters": {
                "ModelName": model_name,
                "PrimaryContainer": {"Image": image, "Mode": "SingleModel"},
                "ExecutionRoleArn": model_role_arn,
            },
            "End": True,
        }},
    })
    sm_arn = _create_state_machine(ctx, sfn, definition, sfn_role_arn)

    done = _await_permission_propagation(sfn, sm_arn)
    assert done["status"] == "SUCCEEDED", (
        f"the CreateModel task must succeed once the role's grants have propagated; got "
        f"{done['status']!r} error={done.get('error')!r} cause={(done.get('cause') or '')[:300]!r}"
    )

    desc = sagemaker.describe_model(ModelName=model_name)
    assert desc["ModelArn"] == model_arn_expect, (
        f"DescribeModel ModelArn was {desc['ModelArn']!r}, expected {model_arn_expect!r}"
    )
    assert desc["PrimaryContainer"]["Image"] == image, (
        f"DescribeModel's container image was {desc['PrimaryContainer']['Image']!r}, expected the "
        f"image the task state passed, {image!r}"
    )
    assert desc["PrimaryContainer"]["Mode"] == "SingleModel", (
        f"DescribeModel's container mode was {desc['PrimaryContainer']['Mode']!r}, expected "
        f"'SingleModel'"
    )
    assert desc["ExecutionRoleArn"] == model_role_arn, (
        f"DescribeModel's ExecutionRoleArn was {desc['ExecutionRoleArn']!r}, expected the role the "
        f"task state passed, {model_role_arn!r}"
    )


def _create_repository(ctx, ecr):
    """A private ECR repository (force-deleted in cleanup). Returns (repositoryUri, repositoryArn)."""
    name = ctx.unique_name("sim2real-xsvc-repo-")
    repo = ecr.create_repository(
        repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK[:200]}]
    )["repository"]
    ctx.on_cleanup(_teardown(
        lambda: ecr.delete_repository(repositoryName=name, force=True), "RepositoryNotFoundException"))
    return repo["repositoryUri"], repo["repositoryArn"]


def _push_image(ctx, ecr, repo_uri):
    """Build a one-layer image from bytes this check ships (no external pull) and push it,
    returning its ``repo_uri:tag`` reference."""
    tag = "sim2real"
    # The registry host is the one the target published; ctx.endpoint_url keeps it on the target.
    registry = urllib.parse.urlsplit(ctx.endpoint_url(repo_uri.split("/")[0])).netloc
    image_ref = f"{registry}/{repo_uri.split('/', 1)[1]}:{tag}"
    with tempfile.TemporaryDirectory() as tmpdir:
        layer_path = f"{tmpdir}/layer.tar"
        with tarfile.open(layer_path, "w") as tf:
            payload = CHECK.encode("utf-8")
            info = tarfile.TarInfo(name="sim2real.txt")
            info.size = len(payload)
            tf.addfile(info, io.BytesIO(payload))
        env = ctx.subprocess_env()
        r = subprocess.run(["docker", "import", layer_path, image_ref], env=env,
                           capture_output=True, text=True, timeout=120)
        assert r.returncode == 0, f"docker import failed: {r.stderr[-400:]}"

        auth = ecr.get_authorization_token()["authorizationData"][0]
        user, password = base64.b64decode(auth["authorizationToken"]).decode().split(":", 1)
        proxy_endpoint = ctx.endpoint_url(auth["proxyEndpoint"])
        r = subprocess.run(
            ["docker", "login", "--username", user, "--password-stdin", proxy_endpoint],
            input=password, env=env, capture_output=True, text=True, timeout=60,
        )
        assert r.returncode == 0, f"docker login to {proxy_endpoint!r} failed: {r.stderr[-400:]}"

        r = subprocess.run(["docker", "push", image_ref], env=env, capture_output=True, text=True,
                           timeout=180)
        assert r.returncode == 0, f"docker push of {image_ref!r} failed: {r.stderr[-400:]}"
        subprocess.run(["docker", "rmi", image_ref], env=env, capture_output=True, text=True,
                       timeout=60)
    return image_ref


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_role(ctx, iam, trust_service, statements):
    """A tagged role trusted by one AWS service, with one inline policy; cleanup registered at once."""
    name = ctx.unique_name("sim2real-xsvc-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": trust_service},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK[:200]}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="inline",
                            PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                       "Statement": statements}))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"))
    return arn


def _create_state_machine(ctx, sfn, definition, role_arn):
    """A tagged STANDARD state machine, retrying while its fresh role is not yet assumable."""
    name = ctx.unique_name("sim2real-xsvc-sm-")
    deadline = time.monotonic() + 90.0
    last = None
    while time.monotonic() < deadline:
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK[:200]}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            last = exc.response["Error"]
            if "not authorized to assume" not in str(exc) and "assume the provided role" not in str(exc):
                raise
            time.sleep(4.0)
    else:
        raise AssertionError(f"state machine role never became assumable: {last!r}")
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                             "StateMachineDoesNotExist"))
    return arn


def _poll_until(probe, predicate, *, timeout_s=180.0, interval_s=2.0, description="condition"):
    """Bounded poll against a clock deadline; raises on timeout."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _run_to_terminal(sfn, sm_arn):
    """Start one execution and poll it to a terminal status."""
    ex = sfn.start_execution(
        stateMachineArn=sm_arn, name="sim2real-x-" + uuid.uuid4().hex[:12], input="{}"
    )["executionArn"]
    return _poll_until(lambda: sfn.describe_execution(executionArn=ex),
                       lambda d: d["status"] != "RUNNING",
                       description=f"execution {ex} reached a terminal status")


def _await_permission_propagation(sfn, sm_arn, *, timeout_s=240.0):
    """Run executions until one ends other than on an IAM propagation failure, and return it: a
    fresh role's grants are not usable by Step Functions at once."""
    deadline = time.monotonic() + timeout_s
    last = {}
    while time.monotonic() < deadline:
        last = _run_to_terminal(sfn, sm_arn)
        cause = last.get("cause") or ""
        if last["status"] != "FAILED" or not any(n in cause for n in _PROPAGATION_NEEDLES):
            return last
        time.sleep(5.0)
    raise AssertionError(
        f"executions still failed on IAM propagation after {timeout_s}s: last status "
        f"{last.get('status')!r}, cause {(last.get('cause') or '')[:300]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
