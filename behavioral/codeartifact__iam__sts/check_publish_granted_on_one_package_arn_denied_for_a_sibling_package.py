"""publish-granted-on-one-package-arn-denied-for-a-sibling-package."""
from __future__ import annotations

import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-granted-on-one-package-arn-denied-for-a-sibling-package"
GROUP = "authorization"
SERVICES = ["codeartifact", "iam", "sts"]

_NAMESPACE = "tooling"
_ALLOWED = "allowed-pkg"
_SIBLING = "sibling-pkg"
_VERSION = "2.1.0"
_POLICY = "package-publish"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; a failed delete raises unless its code means already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _outcome(fn):
    """``fn()``'s response, or the (code, message) it was refused with."""
    try:
        return fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _await(read, ok, *, budget_s: float, waiting_for: str):
    """Poll ``read`` until ``ok``; first pause 2 s, growing; raises on timeout."""
    stop = time.monotonic() + budget_s
    pause = 2.0
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() >= stop:
            raise AssertionError(f"{waiting_for} did not happen within {budget_s:.0f}s; saw {seen!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _session_client(ctx, sts, role_arn: str):
    """A codeartifact client for a session of ``role_arn`` and that session's ARN."""
    pause = 2.0
    for attempt in range(10):
        try:
            assumed = sts.assume_role(RoleArn=role_arn, RoleSessionName="publisher",
                                      DurationSeconds=900)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    c = assumed["Credentials"]
    client = ctx.client("codeartifact", creds={
        "aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"]})
    return client, assumed["AssumedRoleUser"]["Arn"]


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """PublishPackageVersion granted on one package ARN admits that package and refuses a sibling
    package in the same repository with AccessDeniedException, storing nothing, until the grant
    names the sibling's ARN as well.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/repo-policies.html
    """
    ca = ctx.client("codeartifact")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    labels = [{"key": "sim2real", "value": CHECK}]

    domain = ctx.unique_name("sim2real-xsvc-pub-").lower()
    repo = ctx.unique_name("sim2real-xsvc-pubrepo-")
    ca.create_domain(domain=domain, tags=labels)
    ctx.on_cleanup(_teardown(lambda: ca.delete_domain(domain=domain), "ResourceNotFoundException"))
    repo_arn = ca.create_repository(domain=domain, repository=repo, tags=labels)["repository"]["arn"]
    ctx.on_cleanup(_teardown(lambda: ca.delete_repository(domain=domain, repository=repo),
                             "ResourceNotFoundException"))
    partition = repo_arn.split(":")[1]
    assert repo_arn == f"arn:{partition}:codeartifact:{ctx.region}:{ctx.account}:repository/{domain}/{repo}", (
        f"CreateRepository returned ARN {repo_arn!r}")

    def package_arn(name: str) -> str:
        return (f"arn:{partition}:codeartifact:{ctx.region}:{ctx.account}:package/"
                f"{domain}/{repo}/generic/{_NAMESPACE}/{name}")

    role_name = ctx.unique_name("sim2real-xsvc-publisher-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:{re.escape(partition)}:iam::{ctx.account}:role/{re.escape(role_name)}",
                        role_arn), f"CreateRole returned ARN {role_arn!r} for role {role_name!r}"

    def allow(names: list[str]) -> None:
        iam.put_role_policy(RoleName=role_name, PolicyName=_POLICY, PolicyDocument=json.dumps({
            "Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Action": "codeartifact:PublishPackageVersion",
                "Resource": [package_arn(n) for n in names]}]}))

    allow([_ALLOWED])
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=_POLICY), "NoSuchEntity"))

    publisher, session_arn = _session_client(ctx, sts, role_arn)
    assert re.fullmatch(
        rf"arn:{re.escape(partition)}:sts::{ctx.account}:assumed-role/{re.escape(role_name)}/publisher",
        session_arn), f"AssumeRole returned session ARN {session_arn!r} for role {role_name!r}"
    left = ctx.time_left()
    budget = 120.0 if left is None else max(10.0, min(120.0, left - 90.0))

    def publish(name: str, body: bytes):
        return lambda: publisher.publish_package_version(
            domain=domain, repository=repo, format="generic", namespace=_NAMESPACE,
            package=name, packageVersion=_VERSION, assetName=f"{name}.bin", assetContent=body,
            assetSHA256=hashlib.sha256(body).hexdigest())

    allowed_body = f"{_ALLOWED} {_VERSION} contents\n".encode()
    sibling_body = f"{_SIBLING} {_VERSION} contents\n".encode()

    # Positive control: the named package publishes once the grant is live.
    first = _await(lambda: _outcome(publish(_ALLOWED, allowed_body)), lambda r: isinstance(r, dict),
                   budget_s=budget, waiting_for=f"a publish of {_ALLOWED!r} under its package grant")
    assert (first["package"], first["version"], first["status"]) == (_ALLOWED, _VERSION, "Published"), (
        f"the granted publish answered package/version/status "
        f"{(first['package'], first['version'], first['status'])!r}")

    # One difference: the sibling package's ARN is not in the grant.
    denied = _refused(publish(_SIBLING, sibling_body))
    expected = (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: codeartifact:PublishPackageVersion on "
        f"resource: {package_arn(_SIBLING)} because no identity-based policy allows the "
        f"codeartifact:PublishPackageVersion action",
    )
    assert denied == expected, f"publishing the sibling package gave {denied!r}, expected {expected!r}"

    # Nothing was stored for the refused package; the granted one holds exactly its bytes.
    absent = _refused(lambda: ca.describe_package_version(
        domain=domain, repository=repo, format="generic", namespace=_NAMESPACE,
        package=_SIBLING, packageVersion=_VERSION))
    gone = ("ResourceNotFoundException",
            f"The generic package '{_SIBLING}' with namespace '{_NAMESPACE}' does not exist in "
            f"repository '{repo}'.")
    assert absent == gone, f"describing the refused package version gave {absent!r}, expected {gone!r}"
    stored = ca.get_package_version_asset(
        domain=domain, repository=repo, format="generic", namespace=_NAMESPACE, package=_ALLOWED,
        packageVersion=_VERSION, asset=f"{_ALLOWED}.bin")["asset"].read()
    assert stored == allowed_body, f"the granted package serves {stored!r}, expected {allowed_body!r}"

    # Restore: the grant names the sibling, and the identical publish then succeeds.
    allow([_ALLOWED, _SIBLING])
    second = _await(lambda: _outcome(publish(_SIBLING, sibling_body)), lambda r: isinstance(r, dict),
                    budget_s=budget, waiting_for=f"the widened grant to admit {_SIBLING!r}")
    assert (second["package"], second["status"]) == (_SIBLING, "Published"), (
        f"the restored publish answered {(second['package'], second['status'])!r}")
    served = ca.get_package_version_asset(
        domain=domain, repository=repo, format="generic", namespace=_NAMESPACE, package=_SIBLING,
        packageVersion=_VERSION, asset=f"{_SIBLING}.bin")["asset"].read()
    assert served == sibling_body, f"the sibling package serves {served!r}, expected {sibling_body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
