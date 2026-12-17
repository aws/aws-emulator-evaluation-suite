"""batch-get-deployment-instances-over-100-ids-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-deployment-instances-over-100-ids-rejected"
GROUP = "batch-limits"
SERVICES = ["codedeploy"]

_TERMINAL = ("Succeeded", "Failed", "Stopped")
# The reads CodeDeploy makes to resolve a deployment group's hosts; the role grants nothing else.
_ROLE_POLICY = json.dumps({"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow",
    "Action": ["tag:GetResources", "ec2:DescribeInstances", "ec2:DescribeInstanceStatus"],
    "Resource": "*"}]})
_LIMIT = ("BatchLimitExceededException", "BatchGet size limit is 100")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """BatchGetDeploymentInstances serves 26 and 100 instance ids, past the 25 its reference states,
    naming the unknown ones in errorMessage, and refuses 101 distinct ids with BatchLimitExceeded.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_BatchGetDeploymentInstances.html
    """
    cd = ctx.client("codedeploy")
    host, deployment = _deployment_to_one_host(ctx, cd)

    alone = cd.batch_get_deployment_instances(deploymentId=deployment, instanceIds=[host])
    assert alone.get("errorMessage") == "", (
        f"the registered host alone must be served without error, got {alone.get('errorMessage')!r}"
    )
    assert [s["deploymentId"] for s in alone["instancesSummary"]] == [deployment], (
        f"one summary for the deployment must come back, got {len(alone['instancesSummary'])}"
    )

    unknown = [f"{host}-absent{n:02d}" for n in range(99)]
    for size in (26, 100):
        asked = [host] + unknown[: size - 1]
        got = cd.batch_get_deployment_instances(deploymentId=deployment, instanceIds=asked)
        summaries = got["instancesSummary"]
        assert len(summaries) == 1 and summaries[0]["deploymentId"] == deployment, (
            f"{size} ids must return the one registered host's summary, got {len(summaries)}"
        )
        heading, named = _unretrieved(got.get("errorMessage") or "")
        assert heading == f"The following instances cannot be retrieved for the deployment {deployment}", (
            f"unexpected errorMessage heading for {size} ids: {heading!r}"
        )
        missing = set(unknown[: size - 1])
        assert named - {host} == missing, (
            f"errorMessage for {size} ids must name the {len(missing)} unknown ids, "
            f"named {len(named - {host})}, {len(missing - named)} of them missing"
        )

    over = [host] + unknown + [f"{host}-absent99"]
    assert len(set(over)) == 101, f"the refused batch must hold 101 distinct ids, not {len(set(over))}"
    code, message = _refusal(
        lambda: cd.batch_get_deployment_instances(deploymentId=deployment, instanceIds=over)
    )
    assert (code, message) == _LIMIT, f"101 distinct ids must be refused with {_LIMIT!r}, got {(code, message)!r}"

    # The bound counts distinct ids: the registered host repeated 101 times is served.
    repeated = cd.batch_get_deployment_instances(deploymentId=deployment, instanceIds=[host] * 101)
    assert repeated.get("errorMessage") == "" and len(repeated["instancesSummary"]) == 1, (
        f"101 copies of one registered id must be served once without error, got "
        f"{len(repeated['instancesSummary'])} summaries, errorMessage {repeated.get('errorMessage')!r}"
    )


def _unretrieved(message):
    """The heading line and the set of ids the bracketed list on the next line names."""
    heading, _, rest = message.partition("\n")
    inner = rest.strip()
    assert inner.startswith("[") and inner.endswith("]"), f"no bracketed id list in {message[:200]!r}"
    return heading, {part.strip().rstrip(",") for part in inner[1:-1].split(",") if part.strip()}


def _refusal(call):
    """(code, message) of the refused call; a success raises, since this call must be refused."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _deployment_to_one_host(ctx, cd):
    """A Server deployment targeting one registered on-premises host, waiting on that host."""
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    role = ctx.unique_name("sim2real-cdinst-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codedeploy.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=labels)["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="resolve-hosts", PolicyDocument=_ROLE_POLICY)
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=role, PolicyName="resolve-hosts"),
                         "NoSuchEntity"))

    user = ctx.unique_name("sim2real-cdinst-user-")
    user_arn = iam.create_user(UserName=user, Tags=labels)["User"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    host = ctx.unique_name("sim2real-cdinst-host-")
    cd.register_on_premises_instance(instanceName=host, iamUserArn=user_arn)
    ctx.on_cleanup(_undo(lambda: cd.deregister_on_premises_instance(instanceName=host)))
    selector = ctx.unique_name("inst-target-")
    cd.add_tags_to_on_premises_instances(
        instanceNames=[host], tags=[{"Key": "sim2real-cdinst", "Value": selector}]
    )

    bucket = ctx.unique_name("sim2real-cdinst-rev-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_undo(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    bundle = io.BytesIO()
    with zipfile.ZipFile(bundle, "w") as archive:
        archive.writestr("appspec.yml", "version: 0.0\nos: linux\n")
    s3.put_object(Bucket=bucket, Key="bundle.zip", Body=bundle.getvalue())
    ctx.on_cleanup(_undo(lambda: s3.delete_object(Bucket=bucket, Key="bundle.zip"), "NoSuchKey"))

    app = ctx.unique_name("sim2real-cdinst-app-")
    cd.create_application(applicationName=app, computePlatform="Server", tags=labels)
    ctx.on_cleanup(_undo(lambda: cd.delete_application(applicationName=app),
                         "ApplicationDoesNotExistException"))
    group = "hosts"
    # fixed-wait: IAM exposes no signal that CodeDeploy can assume the new role; a deployment
    # started before then fails inside CodeDeploy, so the role gets time to propagate first.
    time.sleep(15)
    for attempt in range(8):
        try:
            cd.create_deployment_group(
                applicationName=app, deploymentGroupName=group, serviceRoleArn=role_arn,
                onPremisesInstanceTagFilters=[
                    {"Key": "sim2real-cdinst", "Value": selector, "Type": "KEY_AND_VALUE"}],
            )
            break
        except ClientError as exc:
            # A new role is assumable by CodeDeploy only once IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))

    deployment = cd.create_deployment(
        applicationName=app, deploymentGroupName=group,
        revision={"revisionType": "S3",
                  "s3Location": {"bucket": bucket, "key": "bundle.zip", "bundleType": "zip"}},
    )["deploymentId"]
    ctx.on_cleanup(lambda d=deployment: _end_deployment(cd, d))
    status, hosts, error = _wait(lambda: _progress(cd, deployment),
                                 lambda p: host in p[1] or p[0] in _TERMINAL, 240,
                                 "the host to join the deployment")
    assert host in hosts and status not in _TERMINAL, (
        f"the deployment must hold the tagged host while it runs; status {status!r}, "
        f"{len(hosts)} host(s), errorInformation {error!r}"
    )
    return host, deployment


def _progress(cd, deployment):
    """(status, hosts listed so far, errorInformation) of the deployment."""
    info = cd.get_deployment(deploymentId=deployment)["deploymentInfo"]
    try:
        hosts = cd.list_deployment_instances(deploymentId=deployment)["instancesList"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DeploymentNotStartedException":
            raise
        hosts = []
    return info.get("status"), hosts, info.get("errorInformation")


def _end_deployment(cd, deployment):
    """Stop the deployment if it still runs and wait until it is terminal."""
    if cd.get_deployment(deploymentId=deployment)["deploymentInfo"]["status"] not in _TERMINAL:
        cd.stop_deployment(deploymentId=deployment)
    _wait(lambda: cd.get_deployment(deploymentId=deployment)["deploymentInfo"]["status"],
          lambda s: s in _TERMINAL, 120, "the deployment to end before its resources go")


def _wait(read, done, budget_s, what):
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s}s waiting for {what}; last {value!r}")
        time.sleep(2)
        value = read()
    return value


def _undo(call, *gone_codes: str):
    """A cleanup that runs ``call`` and raises on any error but the resource's not-found."""

    def cleanup() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return cleanup


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
