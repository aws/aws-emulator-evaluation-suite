"""asset-read-granted-on-one-package-arn-denied-in-its-sibling-repository."""
from __future__ import annotations

import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asset-read-granted-on-one-package-arn-denied-in-its-sibling-repository"
GROUP = "authorization"
SERVICES = ["codeartifact", "iam", "sts"]

_NAMESPACE = "scoping"
_PACKAGE = "payload"
_VERSION = "1.0.0"
_ASSET = "payload.txt"
_POLICY = "repository-read"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


def _until(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)``; the pause backs off from 2 s; raises naming ``what``."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"gave up after {budget_s:.0f}s waiting for {what}; last {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _publish(ca, domain: str, repository: str, body: bytes) -> dict:
    return ca.publish_package_version(
        domain=domain, repository=repository, format="generic", namespace=_NAMESPACE,
        package=_PACKAGE, packageVersion=_VERSION, assetName=_ASSET, assetContent=body,
        assetSHA256=hashlib.sha256(body).hexdigest())


def _read_or_refusal(ca, domain: str, repository: str):
    """The asset bytes, or the (code, message) the read was refused with."""
    try:
        resp = ca.get_package_version_asset(
            domain=domain, repository=repository, format="generic", namespace=_NAMESPACE,
            package=_PACKAGE, packageVersion=_VERSION, asset=_ASSET)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    return resp["asset"].read()


def _assume(sts, role_arn: str, session: str) -> dict:
    """AssumeRole on a new role, retried a bounded number of times while IAM propagates."""
    pause = 2.0
    for attempt in range(10):
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName=session,
                                   DurationSeconds=900)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """GetPackageVersionAsset granted on one repository's package ARN lets a role download that
    package's bytes and refuses the same package in a sibling repository with
    AccessDeniedException naming the sibling's package ARN, until the grant names it too.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/auth-and-access-control-permissions-reference.html
    """
    ca = ctx.client("codeartifact")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    tag = [{"key": "sim2real", "value": CHECK}]

    domain = ctx.unique_name("sim2real-xsvc-d-").lower()
    granted_repo = ctx.unique_name("sim2real-xsvc-granted-")
    sibling_repo = ctx.unique_name("sim2real-xsvc-sibling-")
    ca.create_domain(domain=domain, tags=tag)
    ctx.on_cleanup(_teardown(lambda: ca.delete_domain(domain=domain), "ResourceNotFoundException"))
    repo_arns = {}
    package_arns = {}
    for repo in (granted_repo, sibling_repo):
        arn = ca.create_repository(domain=domain, repository=repo, tags=tag)["repository"]["arn"]
        ctx.on_cleanup(_teardown(lambda r=repo: ca.delete_repository(domain=domain, repository=r),
                                 "ResourceNotFoundException"))
        assert arn == f"arn:{arn.split(':')[1]}:codeartifact:{ctx.region}:{ctx.account}:repository/{domain}/{repo}", (
            f"CreateRepository returned ARN {arn!r} for repository {repo!r} in domain {domain!r}")
        repo_arns[repo] = arn
        package_arns[repo] = (f"arn:{arn.split(':')[1]}:codeartifact:{ctx.region}:{ctx.account}:"
                              f"package/{domain}/{repo}/generic/{_NAMESPACE}/{_PACKAGE}")
    partition = repo_arns[granted_repo].split(":")[1]

    granted_body = f"bytes held by {granted_repo}\n".encode()
    sibling_body = f"bytes held by {sibling_repo}\n".encode()
    for repo, body in ((granted_repo, granted_body), (sibling_repo, sibling_body)):
        published = _publish(ca, domain, repo, body)
        assert published["status"] == "Published", (
            f"publishing to {repo!r} left the version {published['status']!r}, expected 'Published'")

    role_name = ctx.unique_name("sim2real-xsvc-reader-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:{re.escape(partition)}:iam::{ctx.account}:role/{re.escape(role_name)}",
                        role_arn), f"CreateRole returned ARN {role_arn!r} for role {role_name!r}"

    def grant(repos: list[str]) -> None:
        iam.put_role_policy(RoleName=role_name, PolicyName=_POLICY, PolicyDocument=json.dumps({
            "Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Action": "codeartifact:GetPackageVersionAsset",
                "Resource": [package_arns[r] for r in repos]}]}))

    grant([granted_repo])
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=_POLICY), "NoSuchEntity"))

    assumed = _assume(sts, role_arn, "asset-reader")
    session_arn = assumed["AssumedRoleUser"]["Arn"]
    assert re.fullmatch(
        rf"arn:{re.escape(partition)}:sts::{ctx.account}:assumed-role/{re.escape(role_name)}/asset-reader",
        session_arn), f"AssumeRole returned session ARN {session_arn!r} for role {role_name!r}"
    creds = assumed["Credentials"]
    reader = ctx.client("codeartifact", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"]})
    left = ctx.time_left()
    budget = 120.0 if left is None else max(10.0, min(120.0, left - 90.0))

    # Positive control: the granted repository serves its own bytes once the grant is live.
    got = _until(lambda: _read_or_refusal(reader, domain, granted_repo),
                 lambda v: isinstance(v, bytes), budget_s=budget,
                 what="the package-scoped read grant to take effect")
    assert got == granted_body, (
        f"the granted repository served {got!r}, expected the {len(granted_body)} bytes published "
        f"to it ({granted_body!r})")

    # The one difference: the sibling repository's ARN is not in the grant.
    refused = _refusal(lambda: reader.get_package_version_asset(
        domain=domain, repository=sibling_repo, format="generic", namespace=_NAMESPACE,
        package=_PACKAGE, packageVersion=_VERSION, asset=_ASSET))
    expected = (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: codeartifact:GetPackageVersionAsset "
        f"on resource: {package_arns[sibling_repo]} because no identity-based policy allows the "
        f"codeartifact:GetPackageVersionAsset action",
    )
    assert refused == expected, (
        f"reading the sibling repository's asset gave {refused!r}, expected {expected!r}")

    # The refusal withheld nothing from the owner: the sibling still serves its own bytes.
    owner_view = ca.get_package_version_asset(
        domain=domain, repository=sibling_repo, format="generic", namespace=_NAMESPACE,
        package=_PACKAGE, packageVersion=_VERSION, asset=_ASSET)["asset"].read()
    assert owner_view == sibling_body, (
        f"the owner read {owner_view!r} from the sibling repository, expected {sibling_body!r}")

    # Restore: name the sibling too, and the identical read returns the sibling's own bytes.
    grant([granted_repo, sibling_repo])
    restored = _until(lambda: _read_or_refusal(reader, domain, sibling_repo),
                      lambda v: isinstance(v, bytes), budget_s=budget,
                      what="the widened grant to admit the sibling repository")
    assert restored == sibling_body, (
        f"after the grant named the sibling, the read returned {restored!r}, expected "
        f"{sibling_body!r} and not the granted repository's bytes")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
