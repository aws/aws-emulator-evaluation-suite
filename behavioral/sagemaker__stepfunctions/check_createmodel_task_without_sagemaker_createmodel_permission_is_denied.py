"""createmodel-task-without-sagemaker-createmodel-permission-is-denied."""
from __future__ import annotations

import base64
import io
import json
import re
import subprocess
import tarfile
import tempfile
import time
import urllib.parse
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "createmodel-task-without-sagemaker-createmodel-permission-is-denied"
GROUP = "permission-chain"
SERVICES = ["sagemaker", "stepfunctions"]

_TRUST_PROPAGATION_NEEDLES = ("not authorized to assume", "UnrecognizedClientException",
                              "security token included in the request is invalid",
                              "trust relationship policy allows the action")
_GRANT_PROPAGATION_NEEDLES = _TRUST_PROPAGATION_NEEDLES + ("not authorized to perform",)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "dp:native", "plane:data")
def run(ctx) -> None:
    """A Task invoking arn:aws:states:::sagemaker:createModel from a role without
    sagemaker:CreateModel is refused with AccessDeniedException and creates no model, while a
    twin role holding the grant succeeds; granting the one missing action makes it succeed too.
    """
    require_tools("docker")
    iam = ctx.client("iam")
    ecr = ctx.client("ecr")
    sagemaker = ctx.client("sagemaker")
    sfn = ctx.client("stepfunctions")

    repo_uri, repo_arn = _create_repository(ctx, ecr)
    image = _push_image(ctx, ecr, repo_uri)
    model_role_arn = _make_role(ctx, iam, "sagemaker.amazonaws.com", [
        {"Effect": "Allow", "Action": "ecr:GetAuthorizationToken", "Resource": "*"},
        {"Effect": "Allow", "Action": ["ecr:BatchCheckLayerAvailability",
                                      "ecr:GetDownloadUrlForLayer", "ecr:BatchGetImage"],
         "Resource": repo_arn},
    ])

    good_name = ctx.unique_name("sim2real-xsvc-model-good-")
    bad_name = ctx.unique_name("sim2real-xsvc-model-bad-")
    ctx.on_cleanup(_teardown(lambda: sagemaker.delete_model(ModelName=good_name),
                             "ValidationException"))
    ctx.on_cleanup(_teardown(lambda: sagemaker.delete_model(ModelName=bad_name),
                             "ValidationException"))
    good_arn_expect = f"arn:aws:sagemaker:{ctx.region}:{ctx.account}:model/{good_name}"
    bad_arn_expect = f"arn:aws:sagemaker:{ctx.region}:{ctx.account}:model/{bad_name}"

    pass_role_stmt = {"Effect": "Allow", "Action": "iam:PassRole", "Resource": model_role_arn,
                      "Condition": {"StringEquals": {"iam:PassedToService": "sagemaker.amazonaws.com"}}}
    good_role_arn = _make_role(ctx, iam, "states.amazonaws.com", [
        {"Effect": "Allow", "Action": "sagemaker:CreateModel", "Resource": good_arn_expect},
        pass_role_stmt,
    ])
    bad_role_arn = _make_role(ctx, iam, "states.amazonaws.com", [pass_role_stmt])
    bad_role_name = bad_role_arn.rsplit("/", 1)[-1]

    good_sm = _create_state_machine(ctx, sfn, _definition(good_name, image, model_role_arn), good_role_arn)
    bad_sm = _create_state_machine(ctx, sfn, _definition(bad_name, image, model_role_arn), bad_role_arn)

    good = _await_propagation(sfn, good_sm, _GRANT_PROPAGATION_NEEDLES)
    assert good["status"] == "SUCCEEDED", (
        f"control: the role holding sagemaker:CreateModel must SUCCEED; got {good['status']!r} "
        f"error={good.get('error')!r} cause={(good.get('cause') or '')[:300]!r}"
    )
    desc = sagemaker.describe_model(ModelName=good_name)
    assert desc["ModelArn"] == good_arn_expect, (
        f"control model's DescribeModel ModelArn was {desc['ModelArn']!r}, expected "
        f"{good_arn_expect!r}"
    )

    bad = _await_propagation(sfn, bad_sm, _TRUST_PROPAGATION_NEEDLES)
    assert bad["status"] == "FAILED", (
        f"a role without sagemaker:CreateModel must FAIL the task; got {bad['status']!r}"
    )
    assert bad["error"] == "SageMaker.AmazonSageMakerException", (
        f"unexpected error for a createModel task with no grant: error={bad.get('error')!r} "
        f"cause={(bad.get('cause') or '')[:300]!r}"
    )
    cause = bad.get("cause") or ""
    masked_cause = re.sub(r"Request ID: [^;)]+", "Request ID: <request-id>", cause)
    masked_cause = re.sub(
        rf"assumed-role/{re.escape(bad_role_name)}/[A-Za-z0-9=,.@_-]+ is not",
        f"assumed-role/{bad_role_name}/<session> is not", masked_cause)
    expected_cause = (
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{bad_role_name}/<session> is not "
        f"authorized to perform: sagemaker:CreateModel on resource: {bad_arn_expect} because no "
        f"identity-based policy allows the sagemaker:CreateModel action (Service: AmazonSageMaker; "
        f"Status Code: 400; Error Code: AccessDeniedException; Request ID: <request-id>; "
        f"Proxy: null)"
    )
    assert masked_cause == expected_cause, (
        f"the cause must be SageMaker's exact AccessDenied for this role and model; expected "
        f"{expected_cause!r}, got {cause!r}"
    )
    code, message = _error(lambda: sagemaker.describe_model(ModelName=bad_name))
    assert code == "ValidationException", (
        f"DescribeModel of the never-created model returned {code!r}, expected ValidationException"
    )
    assert message == f'Could not find model "{bad_name}".', (
        f"DescribeModel of the never-created model said {message!r}"
    )

    iam.put_role_policy(RoleName=bad_role_name, PolicyName="grant-createmodel", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sagemaker:CreateModel", "Resource": bad_arn_expect}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=bad_role_name, PolicyName="grant-createmodel"),
        "NoSuchEntity"))
    repaired = _await_propagation(sfn, bad_sm, _GRANT_PROPAGATION_NEEDLES)
    assert repaired["status"] == "SUCCEEDED", (
        f"granting sagemaker:CreateModel must let the identical call SUCCEED; got "
        f"{repaired['status']!r} error={repaired.get('error')!r} "
        f"cause={(repaired.get('cause') or '')[:300]!r}"
    )
    desc = sagemaker.describe_model(ModelName=bad_name)
    assert desc["ModelArn"] == bad_arn_expect, (
        f"repaired model's DescribeModel ModelArn was {desc['ModelArn']!r}, expected "
        f"{bad_arn_expect!r}"
    )


def _definition(model_name, image, model_role_arn):
    return json.dumps({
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


def _error(fn) -> tuple[str, str]:
    """The AWS error (code, message) ``fn`` raises; raises if ``fn`` succeeds, so an accepted call
    is never reported as a code mismatch."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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


def _await_propagation(sfn, sm_arn, needles, *, timeout_s=240.0):
    """Run executions until one ends other than on one of ``needles``, and return it: a fresh
    role's trust or grants are not usable by Step Functions at once."""
    deadline = time.monotonic() + timeout_s
    last = {}
    while time.monotonic() < deadline:
        last = _run_to_terminal(sfn, sm_arn)
        cause = last.get("cause") or ""
        if last["status"] != "FAILED" or not any(n in cause for n in needles):
            return last
        time.sleep(5.0)
    raise AssertionError(
        f"executions still failed on IAM propagation after {timeout_s}s: last status "
        f"{last.get('status')!r}, cause {(last.get('cause') or '')[:300]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
