"""asset-read-allowed-only-by-repository-policy-while-unpoliced-sibling-denied."""
from __future__ import annotations

import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asset-read-allowed-only-by-repository-policy-while-unpoliced-sibling-denied"
GROUP = "authorization"
SERVICES = ["codeartifact", "iam", "sts"]

_NS = "resource-grant"
_PKG = "artifact"
_VER = "3.0.1"
_FILE = "artifact.dat"


def _teardown(undo, *not_found: str):
    """Wrap ``undo()`` so a failed delete raises, except for the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _fetch(ca, domain: str, repo: str):
    """The asset's bytes from ``repo``, or the (code, message) refusing the read."""
    try:
        return ca.get_package_version_asset(
            domain=domain, repository=repo, format="generic", namespace=_NS, package=_PKG,
            packageVersion=_VER, asset=_FILE)["asset"].read()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


def _settle(read, good, *, budget_s: float, label: str):
    """Re-read until ``good``; pause from 2 s, growing; raises at the deadline."""
    limit = time.monotonic() + budget_s
    pause = 2.0
    while True:
        val = read()
        if good(val):
            return val
        if time.monotonic() >= limit:
            raise AssertionError(f"timed out after {budget_s:.0f}s on {label}; last {val!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A repository policy naming a same-account role is enough for that role, with no
    identity-based CodeArtifact grant, to download the repository's asset bytes; the same package
    in an unpoliced sibling repository is refused with AccessDeniedException.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/repo-policies.html
    """
    ca = ctx.client("codeartifact")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    marks = [{"key": "sim2real", "value": CHECK}]

    domain = ctx.unique_name("sim2real-xsvc-rp-").lower()
    policed = ctx.unique_name("sim2real-xsvc-policed-")
    bare = ctx.unique_name("sim2real-xsvc-bare-")
    ca.create_domain(domain=domain, tags=marks)
    ctx.on_cleanup(_teardown(lambda: ca.delete_domain(domain=domain), "ResourceNotFoundException"))
    arns = {}
    bodies = {}
    for repo in (policed, bare):
        arns[repo] = ca.create_repository(domain=domain, repository=repo, tags=marks)["repository"]["arn"]
        ctx.on_cleanup(_teardown(lambda r=repo: ca.delete_repository(domain=domain, repository=r),
                                 "ResourceNotFoundException"))
        bodies[repo] = hashlib.sha256(repo.encode()).hexdigest().encode() + b"\n"
        pub = ca.publish_package_version(
            domain=domain, repository=repo, format="generic", namespace=_NS, package=_PKG,
            packageVersion=_VER, assetName=_FILE, assetContent=bodies[repo],
            assetSHA256=hashlib.sha256(bodies[repo]).hexdigest())
        assert pub["status"] == "Published", f"publishing to {repo!r} left status {pub['status']!r}"
    partition = arns[policed].split(":")[1]
    for repo in (policed, bare):
        assert arns[repo] == f"arn:{partition}:codeartifact:{ctx.region}:{ctx.account}:repository/{domain}/{repo}", (
            f"CreateRepository returned ARN {arns[repo]!r} for repository {repo!r}")

    # The role's only identity policy grants nothing in CodeArtifact.
    role_name = ctx.unique_name("sim2real-xsvc-rprole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:{re.escape(partition)}:iam::{ctx.account}:role/{re.escape(role_name)}",
                        role_arn), f"CreateRole returned ARN {role_arn!r} for role {role_name!r}"
    iam.put_role_policy(RoleName=role_name, PolicyName="identity-only", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:GetCallerIdentity", "Resource": "*"}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="identity-only"),
        "NoSuchEntity"))

    pause = 2.0
    for attempt in range(10):
        try:
            assumed = sts.assume_role(RoleArn=role_arn, RoleSessionName="resource-reader",
                                      DurationSeconds=900)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    session_arn = assumed["AssumedRoleUser"]["Arn"]
    assert re.fullmatch(
        rf"arn:{re.escape(partition)}:sts::{ctx.account}:assumed-role/{re.escape(role_name)}/resource-reader",
        session_arn), f"AssumeRole returned session ARN {session_arn!r} for role {role_name!r}"

    # A role created moments ago may not yet resolve as a policy principal; the refusal then is
    # ValidationException, retried a bounded number of times.
    document = json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"AWS": role_arn},
            "Action": ["codeartifact:GetPackageVersionAsset", "codeartifact:ReadFromRepository"],
            "Resource": "*"}]})
    ctx.on_cleanup(_teardown(
        lambda: ca.delete_repository_permissions_policy(domain=domain, repository=policed),
        "ResourceNotFoundException"))
    pause = 2.0
    for attempt in range(10):
        try:
            ca.put_repository_permissions_policy(domain=domain, repository=policed,
                                                 policyDocument=document)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    k = assumed["Credentials"]
    reader = ctx.client("codeartifact", creds={
        "aws_access_key_id": k["AccessKeyId"], "aws_secret_access_key": k["SecretAccessKey"],
        "aws_session_token": k["SessionToken"]})
    left = ctx.time_left()
    budget = 120.0 if left is None else max(10.0, min(120.0, left - 60.0))

    got = _settle(lambda: _fetch(reader, domain, policed), lambda v: isinstance(v, bytes),
                  budget_s=budget, label="the repository policy grant to admit the role")
    assert got == bodies[policed], (
        f"the policed repository served {got!r}, expected its own {bodies[policed]!r}")

    package_arn = (f"arn:{partition}:codeartifact:{ctx.region}:{ctx.account}:package/"
                   f"{domain}/{bare}/generic/{_NS}/{_PKG}")
    assert re.fullmatch(
        rf"arn:[a-z-]+:codeartifact:{ctx.region}:{ctx.account}:package/{re.escape(domain)}/"
        rf"{re.escape(bare)}/generic/{re.escape(_NS)}/{re.escape(_PKG)}", package_arn), (
        f"the sibling package ARN {package_arn!r} does not name repository {bare!r}")
    refused = _fetch(reader, domain, bare)
    expected = (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: codeartifact:GetPackageVersionAsset "
        f"on resource: {package_arn} because no identity-based policy allows the "
        f"codeartifact:GetPackageVersionAsset action",
    )
    assert refused == expected, f"reading from the unpoliced sibling gave {refused!r}, expected {expected!r}"

    # Removing the repository policy withdraws the only grant the role had.
    ca.delete_repository_permissions_policy(domain=domain, repository=policed)
    try:
        leftover = ca.get_repository_permissions_policy(domain=domain, repository=policed)
        no_policy = ("<none>", f"the policy still reads back with keys {sorted(leftover)!r}")
    except ClientError as exc:
        no_policy = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    expected_none = ("ResourceNotFoundException",
                     f"No policy found for (domain, repo): ({domain}, {policed})")
    assert no_policy == expected_none, (
        f"reading the deleted repository policy gave {no_policy!r}, expected {expected_none!r}")
    policed_package = (f"arn:{partition}:codeartifact:{ctx.region}:{ctx.account}:package/"
                       f"{domain}/{policed}/generic/{_NS}/{_PKG}")
    withdrawn = (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: codeartifact:GetPackageVersionAsset "
        f"on resource: {policed_package} because no identity-based policy allows the "
        f"codeartifact:GetPackageVersionAsset action",
    )
    after = _settle(lambda: _fetch(reader, domain, policed), lambda v: not isinstance(v, bytes),
                    budget_s=budget, label="the deleted repository policy to stop admitting the role")
    assert after == withdrawn, f"after deleting the policy the read gave {after!r}, expected {withdrawn!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
