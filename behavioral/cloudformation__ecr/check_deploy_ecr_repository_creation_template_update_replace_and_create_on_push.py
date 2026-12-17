"""deploy-ecr-repository-creation-template-update-replace-and-create-on-push."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-ecr-repository-creation-template-update-replace-and-create-on-push"
GROUP = "deploy"
SERVICES = ["cloudformation", "ecr"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED",
})
_STACK_BUDGET_S = 600.0
_REPLACE_REASON = (
    "Requested update requires the creation of a new physical resource; hence creating one."
)
_MANIFEST_MEDIA_TYPE = "application/vnd.docker.distribution.manifest.v2+json"
_CONFIG_MEDIA_TYPE = "application/vnd.docker.container.image.v1+json"
_LAYER_MEDIA_TYPE = "application/vnd.docker.image.rootfs.diff.tar.gzip"


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:deploy",
    "concern:representation",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A CloudFormation AWS::ECR::RepositoryCreationTemplate takes an in-place property update
    and a Prefix replacement, and its mutability, lifecycle and policy settings apply to the
    repository ECR auto-creates on first push; deleting the stack leaves that repository behind.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ecr-repositorycreationtemplate.html
    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/docker-push-ecr-image.html
    """
    cfn = ctx.client("cloudformation")
    ecr = ctx.client("ecr")
    account = ctx.client("sts").get_caller_identity()["Account"]

    stack_name = ctx.unique_name("sim2real-behav-ecr-rct-")
    prefix_a = ctx.unique_name("sim2realrcta")
    prefix_b = ctx.unique_name("sim2realrctb")

    lifecycle_doc = {
        "rules": [{
            "rulePriority": 1,
            "description": "sim2real deploy check: expire everything past the newest image",
            "selection": {"tagStatus": "any", "countType": "imageCountMoreThan", "countNumber": 1},
            "action": {"type": "expire"},
        }]
    }
    lifecycle_text = json.dumps(lifecycle_doc)
    assert len(lifecycle_text) >= 100, (
        f"a lifecyclePolicy under 100 chars is rejected by ECR; this one is {len(lifecycle_text)}"
    )
    policy_doc = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "AllowOwnAccountGetDownloadUrl",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
            "Action": "ecr:GetDownloadUrlForLayer",
        }],
    }
    policy_text = json.dumps(policy_doc)

    ctx.on_cleanup(lambda: _teardown_stack(cfn, stack_name))
    stack_id = cfn.create_stack(
        StackName=stack_name,
        TemplateBody=_template(prefix_a, "MUTABLE", lifecycle_text, policy_text),
        Tags=[{"Key": "sim2real", "Value": stack_name}],
    )["StackId"]
    status = _await_terminal(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}, expected CREATE_COMPLETE"

    created = _described(ecr, prefix_a)
    assert created["appliedFor"] == ["CREATE_ON_PUSH"], f"appliedFor: {created['appliedFor']!r}"
    assert created["imageTagMutability"] == "MUTABLE", (
        f"imageTagMutability: {created['imageTagMutability']!r}"
    )
    assert json.loads(created["lifecyclePolicy"]) == lifecycle_doc, (
        f"stored lifecycle policy is {created['lifecyclePolicy']!r}, expected the template's own"
    )
    assert json.loads(created["repositoryPolicy"]) == policy_doc, (
        f"stored repository policy is {created['repositoryPolicy']!r}, expected the template's own"
    )
    assert created["encryptionConfiguration"] == {"encryptionType": "AES256"}, (
        f"encryptionConfiguration: {created['encryptionConfiguration']!r}"
    )

    # ---- in-place update: ImageTagMutability is mutable, Prefix (the primary id) stays put ----
    marker = _event_count(cfn, stack_id)
    cfn.update_stack(
        StackName=stack_id,
        TemplateBody=_template(prefix_a, "IMMUTABLE", lifecycle_text, policy_text),
    )
    status = _await_terminal(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"in-place update ended {status!r}"
    rows = _rows_since(cfn, stack_id, marker, "Tmpl")
    assert _REPLACE_REASON not in [r[1] for r in rows], (
        f"a mutability-only change must update in place, not replace: {rows!r}"
    )
    completed = [r for r in rows if r[0] == "UPDATE_COMPLETE"]
    assert completed and completed[-1][2] == prefix_a, (
        f"the in-place update's UPDATE_COMPLETE physical id is "
        f"{completed[-1][2] if completed else None!r}, expected it to stay {prefix_a!r}: {rows!r}"
    )
    after_inplace = _described(ecr, prefix_a)
    assert after_inplace["imageTagMutability"] == "IMMUTABLE", (
        f"imageTagMutability after the in-place update: {after_inplace['imageTagMutability']!r}"
    )

    # ---- replacing update: Prefix is create-only, so a new value replaces the resource ----
    marker = _event_count(cfn, stack_id)
    cfn.update_stack(
        StackName=stack_id,
        TemplateBody=_template(prefix_b, "IMMUTABLE", lifecycle_text, policy_text),
    )
    status = _await_terminal(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"replacing update ended {status!r}"
    rows = _rows_since(cfn, stack_id, marker, "Tmpl")
    assert _REPLACE_REASON in [r[1] for r in rows], (
        f"a Prefix change must replace the resource: {rows!r}"
    )
    completed = [r for r in rows if r[0] == "UPDATE_COMPLETE"]
    assert completed and completed[-1][2] == prefix_b, (
        f"the replacement's UPDATE_COMPLETE physical id is "
        f"{completed[-1][2] if completed else None!r}, expected {prefix_b!r}: {rows!r}"
    )
    deleted_old = [r for r in rows if r[0] == "DELETE_COMPLETE" and r[2] == prefix_a]
    assert deleted_old, (
        f"the superseded resource {prefix_a!r} must be deleted (no UpdateReplacePolicy Retain "
        f"was declared): {rows!r}"
    )
    assert _describe_many(ecr, prefix_a) == [], (
        f"the superseded prefix {prefix_a!r} is still a templated prefix after the replacement"
    )
    replaced = _described(ecr, prefix_b)
    assert replaced["imageTagMutability"] == "IMMUTABLE", (
        f"the replacement's imageTagMutability is {replaced['imageTagMutability']!r}"
    )

    # ---- exercise: a real push to a repository that does not exist yet, under the new prefix --
    repo_name = f"{prefix_b}/{ctx.unique_name('app')}"
    digest = _push_minimal_image(ctx, ecr, repo_name, "v1")
    ctx.on_cleanup(lambda: _delete_repo(ecr, repo_name))

    auto_created = _poll_describe_repository(ecr, repo_name)
    assert auto_created["imageTagMutability"] == "IMMUTABLE", (
        f"the pushed-into repository's imageTagMutability is "
        f"{auto_created['imageTagMutability']!r}, expected the template's IMMUTABLE"
    )
    auto_lifecycle = json.loads(ecr.get_lifecycle_policy(repositoryName=repo_name)["lifecyclePolicyText"])
    assert auto_lifecycle == lifecycle_doc, (
        f"the pushed-into repository's lifecycle policy is {auto_lifecycle!r}, expected the "
        f"template's own"
    )
    auto_policy = json.loads(ecr.get_repository_policy(repositoryName=repo_name)["policyText"])
    assert auto_policy == policy_doc, (
        f"the pushed-into repository's policy is {auto_policy!r}, expected the template's own"
    )
    images = ecr.describe_images(repositoryName=repo_name)["imageDetails"]
    assert [i["imageDigest"] for i in images] == [digest], (
        f"DescribeImages on {repo_name!r} returned {images!r}, expected only the pushed {digest!r}"
    )

    # ---- delete: the template is gone, the repository ECR created on our behalf is not ---------
    cfn.delete_stack(StackName=stack_id)
    status = _await_terminal(cfn, stack_id)
    assert status == "DELETE_COMPLETE", f"stack delete ended {status!r}"
    assert _describe_many(ecr, prefix_b) == [], (
        f"a template under {prefix_b!r} is still reported after DeleteStack"
    )
    surviving = ecr.describe_repositories(repositoryNames=[repo_name])["repositories"][0]
    assert surviving["repositoryName"] == repo_name, (
        f"DeleteStack must leave the repository it caused ECR to create; "
        f"DescribeRepositories lost {repo_name!r}"
    )


def _template(prefix: str, mutability: str, lifecycle_text: str, policy_text: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Tmpl": {
                "Type": "AWS::ECR::RepositoryCreationTemplate",
                "Properties": {
                    "Prefix": prefix,
                    "AppliedFor": ["CREATE_ON_PUSH"],
                    "ImageTagMutability": mutability,
                    "LifecyclePolicy": lifecycle_text,
                    "RepositoryPolicy": policy_text,
                    "EncryptionConfiguration": {"EncryptionType": "AES256"},
                },
            },
        },
    })


def _describe_many(ecr, prefix: str) -> list[dict]:
    return ecr.describe_repository_creation_templates(prefixes=[prefix])["repositoryCreationTemplates"]


def _described(ecr, prefix: str) -> dict:
    found = _describe_many(ecr, prefix)
    assert len(found) == 1, f"describe_repository_creation_templates({prefix!r}) returned {found!r}"
    return found[0]


def _all_events(cfn, stack_id: str) -> list[dict]:
    events: list[dict] = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        events.extend(page["StackEvents"])
    return events[::-1]  # the API pages newest first


def _event_count(cfn, stack_id: str) -> int:
    return len(_all_events(cfn, stack_id))


def _rows_since(cfn, stack_id: str, marker: int, logical_id: str) -> list[tuple]:
    """``(ResourceStatus, ResourceStatusReason, PhysicalResourceId)`` for ``logical_id``, oldest
    first, among events recorded after ``marker`` (an earlier ``_event_count``)."""
    return [
        (e["ResourceStatus"], e.get("ResourceStatusReason"), e.get("PhysicalResourceId"))
        for e in _all_events(cfn, stack_id)[marker:]
        if e["LogicalResourceId"] == logical_id
    ]


def _await_terminal(cfn, stack_id: str, timeout_s: float = _STACK_BUDGET_S) -> str:
    deadline = time.monotonic() + timeout_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _TERMINAL:
            return status
        if time.monotonic() >= deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(3)


def _teardown_stack(cfn, stack_name: str) -> None:
    """Idempotent: a no-op once the in-band ``delete_stack`` in ``run`` already finished."""
    try:
        stack_id = cfn.describe_stacks(StackName=stack_name)["Stacks"][0]["StackId"]
    except ClientError as exc:
        if f"Stack with id {stack_name} does not exist" in exc.response["Error"].get("Message", ""):
            return
        raise
    status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS"):
        status = _await_terminal(cfn, stack_id)
    if status != "DELETE_COMPLETE":
        cfn.delete_stack(StackName=stack_id)
        status = _await_terminal(cfn, stack_id)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack {stack_id} did not reach DELETE_COMPLETE in teardown: {status!r}")


def _delete_repo(ecr, name: str) -> None:
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


def _poll_describe_repository(ecr, name: str, timeout_s: float = 30.0) -> dict:
    """DescribeRepositories for a repository a push just created; a bounded retry absorbs any
    lag between the manifest PUT answering 201 and the repository becoming describable."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return ecr.describe_repositories(repositoryNames=[name])["repositories"][0]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryNotFoundException" or time.monotonic() >= deadline:
                raise
            time.sleep(2)


# ===== the raw ECR/Docker Registry HTTP API v2 push, with no local image or docker daemon =====

def _registry_endpoint_and_auth(ctx, ecr) -> tuple[str, dict]:
    """The published proxyEndpoint, reached on the target, and its Basic auth header."""
    data = ecr.get_authorization_token()["authorizationData"][0]
    return ctx.endpoint_url(data["proxyEndpoint"].rstrip("/")), {"Authorization": f"Basic {data['authorizationToken']}"}


def _http(method: str, url: str, headers: dict, data: bytes | None = None):
    req = urllib.request.Request(url, data=data, method=method)
    for key, value in headers.items():
        req.add_header(key, value)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        body = exc.read() if hasattr(exc, "read") else b""
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, body


def _push_blob(ctx, base: str, repo: str, auth: dict, data: bytes) -> str:
    """Initiate a monolithic blob upload and complete it in one PUT; return its sha256 digest."""
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    status, headers, body = _http("POST", f"{base}/v2/{repo}/blobs/uploads/", auth, b"")
    assert status == 202, f"blob upload initiation for {repo!r} answered {status!r}: {body[:300]!r}"
    location = headers.get("location")
    assert location, f"blob upload initiation for {repo!r} carried no Location header: {headers!r}"
    upload_url = ctx.endpoint_url(urllib.parse.urljoin(base + "/", location))
    joiner = "&" if "?" in upload_url else "?"
    put_headers = {**auth, "Content-Type": "application/octet-stream"}
    put_status, put_resp_headers, put_body = _http(
        "PUT", f"{upload_url}{joiner}digest={digest}", put_headers, data
    )
    assert put_status == 201, (
        f"completing the blob upload for {repo!r} answered {put_status!r}: {put_body[:300]!r}"
    )
    assert put_resp_headers.get("docker-content-digest") == digest, (
        f"the completed blob's Docker-Content-Digest is "
        f"{put_resp_headers.get('docker-content-digest')!r}, expected {digest!r}"
    )
    return digest


def _push_minimal_image(ctx, ecr, repo: str, tag: str) -> str:
    """Push a synthetic single-layer image to ``repo`` with no prior repository and no docker
    daemon; return the manifest digest the registry minted."""
    base, auth = _registry_endpoint_and_auth(ctx, ecr)

    layer_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=layer_buf, mode="wb", mtime=0) as gz:
        gz.write(b"sim2real-repository-creation-template-probe")
    layer_bytes = layer_buf.getvalue()
    layer_digest = _push_blob(ctx, base, repo, auth, layer_bytes)

    config_bytes = json.dumps({
        "architecture": "amd64",
        "os": "linux",
        "config": {},
        "rootfs": {"type": "layers", "diff_ids": [layer_digest]},
    }).encode("utf-8")
    config_digest = _push_blob(ctx, base, repo, auth, config_bytes)

    manifest = {
        "schemaVersion": 2,
        "mediaType": _MANIFEST_MEDIA_TYPE,
        "config": {"mediaType": _CONFIG_MEDIA_TYPE, "size": len(config_bytes), "digest": config_digest},
        "layers": [{"mediaType": _LAYER_MEDIA_TYPE, "size": len(layer_bytes), "digest": layer_digest}],
    }
    manifest_bytes = json.dumps(manifest).encode("utf-8")
    manifest_digest = "sha256:" + hashlib.sha256(manifest_bytes).hexdigest()
    status, headers, body = _http(
        "PUT", f"{base}/v2/{repo}/manifests/{tag}",
        {**auth, "Content-Type": _MANIFEST_MEDIA_TYPE}, manifest_bytes,
    )
    assert status == 201, (
        f"the manifest PUT that must auto-create {repo!r} answered {status!r}: {body[:300]!r}"
    )
    assert headers.get("docker-content-digest") == manifest_digest, (
        f"the pushed manifest's Docker-Content-Digest is {headers.get('docker-content-digest')!r}, "
        f"expected its own sha256 {manifest_digest!r}"
    )
    return manifest_digest


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
