"""create-on-push-template-role-tags-and-locks-the-repository-it-creates."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import re
import tarfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-on-push-template-role-tags-and-locks-the-repository-it-creates"
GROUP = "repository-creation-template"
SERVICES = ["ecr", "iam"]

_LAYER_TYPE = "application/vnd.oci.image.layer.v1.tar+gzip"
_CONFIG_TYPE = "application/vnd.oci.image.config.v1+json"
_MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _layer(text: str) -> bytes:
    """A gzipped tar holding one file whose content the check writes."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        body = text.encode()
        info = tarfile.TarInfo("payload/note.txt")
        info.size = len(body)
        info.mtime = 0
        tar.addfile(info, io.BytesIO(body))
    return gzip.compress(raw.getvalue(), mtime=0)


def _upload_blob(ecr, repo: str, blob: bytes) -> str:
    """Upload one blob through the layer API and return its digest."""
    digest = _sha(blob)
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(repositoryName=repo, uploadId=upload, partFirstByte=0,
                          partLastByte=len(blob) - 1, layerPartBlob=blob)
    done = ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[digest])
    assert done["layerDigest"] == digest, (
        f"CompleteLayerUpload reported {done['layerDigest']!r}, the blob's digest is {digest!r}"
    )
    return digest


def _manifest(ecr, repo: str, text: str) -> str:
    """Push a layer and a config for ``text`` and return the OCI manifest naming them."""
    layer = _layer(text)
    layer_digest = _upload_blob(ecr, repo, layer)
    diff_id = "sha256:" + hashlib.sha256(gzip.decompress(layer)).hexdigest()
    config = json.dumps({
        "architecture": "amd64", "os": "linux",
        "config": {"Cmd": ["/bin/true"]},
        "rootfs": {"type": "layers", "diff_ids": [diff_id]},
    }, sort_keys=True).encode()
    config_digest = _upload_blob(ecr, repo, config)
    return json.dumps({
        "schemaVersion": 2, "mediaType": _MANIFEST_TYPE,
        "config": {"mediaType": _CONFIG_TYPE, "digest": config_digest, "size": len(config)},
        "layers": [{"mediaType": _LAYER_TYPE, "digest": layer_digest, "size": len(layer)}],
    }, sort_keys=True)


def _first_upload(ecr, repo: str) -> str:
    """Start the first upload into ``repo``, retrying while the new role propagates in IAM."""
    for attempt in range(9):
        try:
            return ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryNotFoundException" or attempt == 8:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _settled_tags(ecr, arn: str, keys: set[str], budget_s: float = 60.0) -> dict:
    """The repository's tags once every key in ``keys`` is present; raises at the bound."""
    deadline = time.monotonic() + budget_s
    while True:
        found = {t["Key"]: t["Value"] for t in ecr.list_tags_for_resource(resourceArn=arn)["tags"]}
        if keys <= set(found):
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"after {budget_s}s the repository carries tags {found!r}, "
                                 f"missing {sorted(keys - set(found))!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A push to a missing repository under a CREATE_ON_PUSH template's prefix creates it with the
    template's tags and immutable tags, and serves the image;
    a push under no template's prefix is refused with RepositoryNotFoundException.
    """
    ecr = ctx.client("ecr")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-xsvc-rct-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ecr.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN of unexpected shape: {role_arn!r}"
    )
    iam.put_role_policy(RoleName=role, PolicyName="repository-creation", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["ecr:CreateRepository", "ecr:TagResource"],
            "Resource": "*"}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="repository-creation"),
        "NoSuchEntity"))

    prefix = ctx.unique_name("sim2real-xsvc-cop-").lower()
    template = ecr.create_repository_creation_template(
        prefix=prefix, appliedFor=["CREATE_ON_PUSH"], customRoleArn=role_arn,
        imageTagMutability="IMMUTABLE", description="sim2real create-on-push template",
        resourceTags=[{"Key": "sim2real", "Value": CHECK},
                      {"Key": "team", "Value": "registry-templates"}],
    )["repositoryCreationTemplate"]
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository_creation_template(prefix=prefix),
                             "TemplateNotFoundException"))
    assert template["customRoleArn"] == role_arn, (
        f"template customRoleArn is {template.get('customRoleArn')!r}, expected the created role"
    )

    repo = f"{prefix}/service"
    stray = f"{prefix}-untemplated/service"
    for name in (repo, stray):
        ctx.on_cleanup(_teardown(
            lambda n=name: ecr.delete_repository(repositoryName=n, force=True),
            "RepositoryNotFoundException"))

    # The first upload is what makes ECR create the repository from the template.
    _first_upload(ecr, repo)
    described = ecr.describe_repositories(repositoryNames=[repo])["repositories"][0]

    code, msg = _refusal(lambda: ecr.initiate_layer_upload(repositoryName=stray))
    assert (code, msg) == ("RepositoryNotFoundException",
                           f"The repository with name '{stray}' does not exist in the registry "
                           f"with id '{ctx.account}'"), (
        f"after the templated push succeeded, a push under no template's prefix answered {code!r}: {msg!r}"
    )

    manifest = _manifest(ecr, repo, f"first build of {repo}\n")
    pushed = ecr.put_image(repositoryName=repo, imageManifest=manifest,
                           imageManifestMediaType=_MANIFEST_TYPE, imageTag="v1")["image"]
    assert pushed["imageId"]["imageDigest"] == _sha(manifest.encode()), (
        f"PutImage digest {pushed['imageId'].get('imageDigest')!r} is not the manifest's sha256"
    )

    assert described["imageTagMutability"] == "IMMUTABLE", (
        f"the created repository has mutability {described['imageTagMutability']!r}, "
        "expected the template's IMMUTABLE"
    )
    tag_map = _settled_tags(ecr, described["repositoryArn"], {"sim2real", "team"})
    assert tag_map == {"sim2real": CHECK, "team": "registry-templates"}, (
        f"the created repository carries tags {tag_map!r}, expected the template's two tags"
    )

    fetched = ecr.batch_get_image(repositoryName=repo, imageIds=[{"imageTag": "v1"}],
                                  acceptedMediaTypes=[_MANIFEST_TYPE])
    assert fetched["failures"] == [] and len(fetched["images"]) == 1, (
        f"BatchGetImage for v1 returned failures {fetched['failures']!r}"
    )
    assert json.loads(fetched["images"][0]["imageManifest"]) == json.loads(manifest), (
        "BatchGetImage served a manifest that differs from the one pushed"
    )

    rebuilt = _manifest(ecr, repo, f"second build of {repo}\n")
    code, msg = _refusal(lambda: ecr.put_image(
        repositoryName=repo, imageManifest=rebuilt,
        imageManifestMediaType=_MANIFEST_TYPE, imageTag="v1"))
    assert (code, msg) == ("ImageTagAlreadyExistsException",
                           f"The image tag 'v1' already exists in the '{repo}' repository and "
                           "cannot be overwritten because the tag is immutable."), (
        f"re-pushing tag v1 to the template-created repository answered {code!r}: {msg!r}"
    )

    code, msg = _refusal(lambda: ecr.describe_repositories(repositoryNames=[stray]))
    assert code == "RepositoryNotFoundException", (
        f"the refused untemplated push left a repository behind: {code!r} {msg!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
