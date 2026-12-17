"""repository-policy-put-replaces-a-deny-on-its-own-action."""
from __future__ import annotations

import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "repository-policy-put-replaces-a-deny-on-its-own-action"
GROUP = "repository-policy"
SERVICES = ["codeartifact"]

_CONTENT = b"bytes behind a repository policy that is later replaced\n"


def _on_teardown(undo, *missing: str):
    """Cleanup that re-raises every refusal except the resource's own missing codes."""

    def act() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return act


def _delete_domain(ca, domain: str) -> None:
    """DeleteDomain, backing off on ConflictException until its repositories are gone."""
    wait = 1.0
    for attempt in range(8):
        try:
            ca.delete_domain(domain=domain)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 7:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 8.0)


def _read_asset(ca, domain: str, repo: str):
    """(bytes, None) when the asset reads, (None, (code, message)) when it is refused."""
    try:
        out = ca.get_package_version_asset(
            domain=domain, repository=repo, format="generic", namespace="guarded",
            package="artifact", packageVersion="1.0.0", asset="artifact.bin",
        )
    except ClientError as exc:
        return None, (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    return out["asset"].read(), None


def _settle(read, done, what: str, budget_s: float = 90.0):
    """Poll ``read`` until ``done(value)``; policy enforcement converges after the write."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read {value!r} after {budget_s}s")
        time.sleep(2.0)


def _revision_of(policy: dict, which: str) -> str:
    """The policy's revision, asserted to be an opaque revision token."""
    revision = policy.get("revision")
    assert isinstance(revision, str) and re.fullmatch(r"[A-Za-z0-9+/=_-]{16,}", revision), (
        f"the {which} put returned revision {revision!r}, not an opaque revision token"
    )
    return revision


def _document(principal: str, effect: str, actions, sid: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": sid, "Effect": effect, "Principal": {"AWS": principal},
            "Action": actions, "Resource": "*",
        }],
    })


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A repository policy denying the asset read and PutRepositoryPermissionsPolicy itself is still
    replaced by a put (the stored policy is ignored for that call), and the replacement lifts the deny.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/repo-policies.html
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-rp-").lower()
    repo = ctx.unique_name("sim2real-rp-repo-")
    label = [{"key": "sim2real", "value": CHECK}]
    account_root = f"arn:aws:iam::{ctx.account}:root"

    ca.create_domain(domain=domain, tags=label)
    ctx.on_cleanup(lambda: _delete_domain(ca, domain))
    ca.create_repository(domain=domain, repository=repo, tags=label)
    ctx.on_cleanup(_on_teardown(
        lambda: ca.delete_repository(domain=domain, repository=repo), "ResourceNotFoundException"))

    ca.publish_package_version(
        domain=domain, repository=repo, format="generic", namespace="guarded", package="artifact",
        packageVersion="1.0.0", assetName="artifact.bin", assetContent=_CONTENT,
        assetSHA256=hashlib.sha256(_CONTENT).hexdigest(),
    )
    body, err = _read_asset(ca, domain, repo)
    assert (body, err) == (_CONTENT, None), f"the asset read before any policy gave {err!r}"

    deny = _document(account_root, "Deny", [
        "codeartifact:GetPackageVersionAsset", "codeartifact:PutRepositoryPermissionsPolicy",
    ], "DenyAssetAndPolicyWrite")
    first = ca.put_repository_permissions_policy(
        domain=domain, repository=repo, policyDocument=deny
    )["policy"]
    first_revision = _revision_of(first, "first")
    ctx.on_cleanup(_on_teardown(
        lambda: ca.delete_repository_permissions_policy(domain=domain, repository=repo),
        "ResourceNotFoundException"))

    _, denied = _settle(lambda: _read_asset(ca, domain, repo), lambda r: r[1] is not None,
                        "asset read under the deny policy")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    package_arn = (
        f"arn:aws:codeartifact:{ctx.region}:{ctx.account}:package/{domain}/{repo}"
        "/generic/guarded/artifact"
    )
    assert denied == ("AccessDeniedException", (
        f"User: {caller} is not authorized to perform: codeartifact:GetPackageVersionAsset "
        f"on resource: {package_arn} with an explicit deny in a resource-based policy"
    )), f"the denied asset read gave {denied!r}"

    allow = _document(account_root, "Allow", "codeartifact:ReadFromRepository", "AllowRead")
    second = ca.put_repository_permissions_policy(
        domain=domain, repository=repo, policyDocument=allow
    )["policy"]
    second_revision = _revision_of(second, "replacing")
    assert second_revision != first_revision, (
        "the replacing put kept the first policy's revision"
    )

    stored = ca.get_repository_permissions_policy(domain=domain, repository=repo)["policy"]
    assert json.loads(stored["document"]) == json.loads(allow), (
        f"the stored policy is {stored['document']!r}, expected only the replacement document"
    )
    assert stored["revision"] == second_revision, (
        "GetRepositoryPermissionsPolicy reported a revision other than the replacing put's"
    )

    body, err = _settle(lambda: _read_asset(ca, domain, repo), lambda r: r[1] is None,
                        "asset read after the deny was replaced")
    assert body == _CONTENT, f"the asset read after replacement returned {len(body)} other bytes"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
