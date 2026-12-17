"""register-container-properties-job-definition-for-managed-instances-rejected."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-container-properties-job-definition-for-managed-instances-rejected"
GROUP = "managed-instances-jobs"
SERVICES = ["batch"]

_TAG = {"sim2real": "mi-container-properties-refused"}
_RESOURCES = [{"type": "VCPU", "value": "1"}, {"type": "MEMORY", "value": "1024"}]


def _refusal(fn):
    """``(code, message, http status, request id)`` of the error ``fn`` raises; success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err, meta = exc.response["Error"], exc.response["ResponseMetadata"]
        return err.get("Code"), err.get("Message"), meta["HTTPStatusCode"], meta.get("RequestId")
    raise AssertionError(f"expected the registration to be refused, but it succeeded: {result!r}")


def _ignore_missing(fn, *codes: str) -> None:
    """Run a delete; only the resource's own not-found codes mean it is already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _execution_role(ctx, iam, repo_arn: str) -> str:
    """A task execution role allowed to pull only from the check's own repository."""
    name = ctx.unique_name("sim2real-behav-mi-exec-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])["Role"]["Arn"]

    def teardown() -> None:
        _ignore_missing(lambda: iam.delete_role_policy(RoleName=name, PolicyName="image-pull"),
                        "NoSuchEntity")
        _ignore_missing(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")

    ctx.on_cleanup(teardown)
    assert arn == f"arn:aws:iam::{ctx.account}:role/{name}", f"CreateRole returned ARN {arn!r}"
    pull = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["ecr:GetAuthorizationToken"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer",
                                       "ecr:BatchCheckLayerAvailability"], "Resource": repo_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="image-pull", PolicyDocument=json.dumps(pull))
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """RegisterJobDefinition refuses containerProperties for MANAGED_INSTANCES with ClientException
    (400) whose message ends in that response's own request id, stores nothing under the name, and
    the same container expressed as ecsProperties registers as revision 1.
    """
    bat, ecr, iam = ctx.client("batch"), ctx.client("ecr"), ctx.client("iam")
    repo = ecr.create_repository(
        repositoryName=ctx.unique_name("sim2real-behav-mi-repo-"),
        tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])["repository"]
    ctx.on_cleanup(lambda n=repo["repositoryName"]: _ignore_missing(
        lambda: ecr.delete_repository(repositoryName=n, force=True),
        "RepositoryNotFoundException"))
    expected_repo_arn = f"arn:aws:ecr:{ctx.region}:{ctx.account}:repository/{repo['repositoryName']}"
    assert repo["repositoryArn"] == expected_repo_arn, f"repository ARN {repo['repositoryArn']!r}"
    exec_arn = _execution_role(ctx, iam, repo["repositoryArn"])
    image = f"{repo['repositoryUri']}:v1"

    jd_name = ctx.unique_name("sim2real-behav-mi-jd-")
    code, message, status, request_id = _refusal(lambda: bat.register_job_definition(
        jobDefinitionName=jd_name, type="container", platformCapabilities=["MANAGED_INSTANCES"],
        containerProperties={"image": image, "command": ["echo", "container-properties"],
                             "executionRoleArn": exec_arn, "resourceRequirements": _RESOURCES},
        tags=_TAG))
    assert request_id, "the refusal carried no request id in its response metadata"
    expected = ("Error executing request, Exception : Cannot use ECS containerProperties for "
                f"MANAGED_INSTANCES, RequestId: {request_id}")
    assert (code, message) == ("ClientException", expected), (
        f"containerProperties with MANAGED_INSTANCES gave {(code, message)!r}")
    assert status == 400, f"the refusal answered HTTP {status!r}, expected 400"

    stored = bat.describe_job_definitions(jobDefinitionName=jd_name)["jobDefinitions"]
    assert stored == [], f"the refused registration stored {len(stored)} definition(s)"

    ok = bat.register_job_definition(
        jobDefinitionName=jd_name, type="container", platformCapabilities=["MANAGED_INSTANCES"],
        ecsProperties={"taskProperties": [{"executionRoleArn": exec_arn, "containers": [
            {"name": "main", "image": image, "essential": True,
             "command": ["echo", "ecs-properties"], "resourceRequirements": _RESOURCES}]}]},
        tags=_TAG)
    jd_arn = ok["jobDefinitionArn"]
    ctx.on_cleanup(lambda: _ignore_missing(
        lambda: bat.deregister_job_definition(jobDefinition=jd_arn), "ClientException"))
    assert jd_arn == f"arn:aws:batch:{ctx.region}:{ctx.account}:job-definition/{jd_name}:1", (
        f"the ecsProperties registration returned ARN {jd_arn!r}, expected revision 1")
    assert ok["revision"] == 1, f"the ecsProperties registration is revision {ok['revision']!r}"

    found = bat.describe_job_definitions(jobDefinitions=[jd_arn])["jobDefinitions"]
    assert len(found) == 1, f"DescribeJobDefinitions returned {len(found)} definitions"
    jd = found[0]
    assert (jd["status"], jd["platformCapabilities"]) == ("ACTIVE", ["MANAGED_INSTANCES"]), (
        f"definition reads status {jd['status']!r}, capabilities {jd['platformCapabilities']!r}")
    assert "containerProperties" not in jd, "the ecsProperties definition reports containerProperties"
    container = jd["ecsProperties"]["taskProperties"][0]["containers"][0]
    assert (container["image"], container["command"]) == (image, ["echo", "ecs-properties"]), (
        f"the stored container is {container!r}")

    bat.deregister_job_definition(jobDefinition=jd_arn)
    after = bat.describe_job_definitions(jobDefinitions=[jd_arn])["jobDefinitions"]
    assert [d["status"] for d in after] == ["INACTIVE"], (
        f"after deregistering, the definition reads {[d['status'] for d in after]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
