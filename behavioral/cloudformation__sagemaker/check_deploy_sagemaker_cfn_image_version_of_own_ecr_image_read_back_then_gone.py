"""deploy-sagemaker-cfn-image-version-of-own-ecr-image-read-back-then-gone."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-sagemaker-cfn-image-version-of-own-ecr-image-read-back-then-gone"
GROUP = "deploy"
SERVICES = ["cloudformation", "sagemaker"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the image, the template, then run(). ----

_MANIFEST_TYPE = "application/vnd.docker.distribution.manifest.v2+json"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except for ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _blob(ecr, repo, data):
    """Upload ``data`` as one layer blob of ``repo``; return its sha256 digest."""
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(repositoryName=repo, uploadId=upload, partFirstByte=0,
                          partLastByte=len(data) - 1, layerPartBlob=data)
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[digest])
    return digest


def _push_image(ecr, repo, tag):
    """Push a one-layer image whose only file the check writes; return the manifest digest."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        payload = b"sagemaker image version payload\n"
        info = tarfile.TarInfo("opt/payload.txt")
        info.size, info.mtime, info.mode = len(payload), 0, 0o644
        tar.addfile(info, io.BytesIO(payload))
    layer_tar = raw.getvalue()
    layer = gzip.compress(layer_tar, mtime=0)
    config = json.dumps({
        "architecture": "amd64", "os": "linux", "config": {"Cmd": ["/bin/true"]},
        "rootfs": {"type": "layers",
                   "diff_ids": ["sha256:" + hashlib.sha256(layer_tar).hexdigest()]},
    }, separators=(",", ":")).encode()
    layer_digest = _blob(ecr, repo, layer)
    config_digest = _blob(ecr, repo, config)
    manifest = json.dumps({
        "schemaVersion": 2, "mediaType": _MANIFEST_TYPE,
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json",
                   "size": len(config), "digest": config_digest},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    "size": len(layer), "digest": layer_digest}],
    }, separators=(",", ":"))
    image = ecr.put_image(repositoryName=repo, imageManifest=manifest,
                          imageManifestMediaType=_MANIFEST_TYPE, imageTag=tag)["image"]
    return image["imageId"]["imageDigest"]


def _template(image_name, role_name, repo_arn, base_image, with_version=True):
    doc = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "ImageRole": {"Type": "AWS::IAM::Role", "Properties": {
                "RoleName": role_name,
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]},
                "Policies": [{"PolicyName": "pull-own-image", "PolicyDocument": {
                    "Version": "2012-10-17", "Statement": [
                        {"Effect": "Allow", "Action": ["ecr:BatchGetImage",
                                                       "ecr:GetDownloadUrlForLayer",
                                                       "ecr:BatchCheckLayerAvailability"],
                         "Resource": repo_arn},
                        {"Effect": "Allow", "Action": "ecr:GetAuthorizationToken",
                         "Resource": "*"}]}}],
            }},
            "Image": {"Type": "AWS::SageMaker::Image", "Properties": {
                "ImageName": image_name,
                "ImageRoleArn": {"Fn::GetAtt": ["ImageRole", "Arn"]},
                "Tags": [{"Key": "sim2real", "Value": image_name}],
            }},
            "Version": {"Type": "AWS::SageMaker::ImageVersion", "DependsOn": "Image",
                        "Properties": {
                "ImageName": image_name,
                "BaseImage": base_image,
                "JobType": "TRAINING",
                "Processor": "CPU",
                "ProgrammingLang": "Python 3.12",
                "MLFramework": "PyTorch 2.3",
                "Horovod": False,
                "VendorGuidance": "STABLE",
                "ReleaseNotes": "first cut of the payload image",
            }},
        },
        "Outputs": {
            "VersionRef": {"Value": {"Ref": "Version"}},
            "VersionArn": {"Value": {"Fn::GetAtt": ["Version", "ImageVersionArn"]}},
            "ContainerImage": {"Value": {"Fn::GetAtt": ["Version", "ContainerImage"]}},
            "ImageArn": {"Value": {"Fn::GetAtt": ["Version", "ImageArn"]}},
        },
    }
    if not with_version:
        del doc["Resources"]["Version"], doc["Outputs"]
    return json.dumps(doc)


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's SageMaker image version of the check's own ECR image reads back through SageMaker.

    Ref, GetAtt and every templated property match; an update dropping the version leaves it not
    found while its image answers, and the stack delete removes the image.
    """
    cf = ctx.client("cloudformation")
    sm = ctx.client("sagemaker")
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-cfnsmimg-")
    image_name = ctx.unique_name("sim2real-img-")
    role_name = ctx.unique_name("sim2real-cfnsmimg-role-")
    stack = ctx.unique_name("sim2real-cfnsmimg-st-")

    repo_arn = ecr.create_repository(
        repositoryName=repo, tags=[{"Key": "sim2real", "Value": repo}]
    )["repository"]["repositoryArn"]
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=repo, force=True),
                             "RepositoryNotFoundException"))
    registry = repo_arn.split(":")[4]
    base_image = f"{registry}.dkr.ecr.{ctx.region}.amazonaws.com/{repo}:v1"
    digest = _push_image(ecr, repo, "v1")

    stack_id = create_stack(ctx, cf, stack, _template(image_name, role_name, repo_arn, base_image),
                            Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    prefix = f"arn:{partition}:sagemaker:{ctx.region}:{ctx.account}"
    want_arn = f"{prefix}:image-version/{image_name}/1"

    # Ref against an independent list of the image's versions, then the version's own read.
    listed = until(lambda: paginate(sm, "list_image_versions", "ImageVersions",
                                    ImageName=image_name),
                   lambda rows: len(rows) == 1)
    assert (listed[0]["ImageVersionArn"], listed[0]["ImageVersionStatus"]) == (
        out["VersionRef"], "CREATED"
    ), f"ListImageVersions {listed!r} for Ref {out['VersionRef']!r}"
    desc = sm.describe_image_version(ImageName=image_name, Version=1)
    got = (out["VersionRef"], out["VersionArn"], desc["ImageVersionArn"], desc["Version"],
           out["ImageArn"], desc["ImageArn"])
    want = (want_arn, want_arn, want_arn, 1, f"{prefix}:image/{image_name}",
            f"{prefix}:image/{image_name}")
    assert got == want, f"identifiers {got!r}, expected {want!r}"
    container = f"{registry}.dkr.ecr.{ctx.region}.amazonaws.com/{repo}@{digest}"
    got = (desc["BaseImage"], desc["ContainerImage"], out["ContainerImage"])
    assert got == (base_image, container, container), (
        f"BaseImage/ContainerImage {got!r}, expected {(base_image, container)!r}"
    )
    props = {k: desc.get(k) for k in ("ImageVersionStatus", "JobType", "Processor",
                                      "ProgrammingLang", "MLFramework", "Horovod",
                                      "VendorGuidance", "ReleaseNotes")}
    assert props == {"ImageVersionStatus": "CREATED", "JobType": "TRAINING", "Processor": "CPU",
                     "ProgrammingLang": "Python 3.12", "MLFramework": "PyTorch 2.3",
                     "Horovod": False, "VendorGuidance": "STABLE",
                     "ReleaseNotes": "first cut of the payload image"}, f"version reads {props!r}"

    # Child before parent: an update dropping only the version leaves the image answering.
    cf.update_stack(StackName=stack_id, Capabilities=["CAPABILITY_NAMED_IAM"],
                    TemplateBody=_template(image_name, role_name, repo_arn, base_image,
                                           with_version=False))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"version-dropping update ended {status!r}"
    until_raises(lambda: sm.describe_image_version(ImageName=image_name, Version=1))
    version_gone = ("ResourceNotFound", f"ImageVersion with ARN {want_arn} does not exist")
    expect_error(lambda: sm.describe_image_version(ImageName=image_name, Version=1),
                 *version_gone)
    image = sm.describe_image(ImageName=image_name)
    assert (image["ImageArn"], image["ImageStatus"]) == (f"{prefix}:image/{image_name}",
                                                         "CREATED"), f"image reads {image!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: sm.describe_image(ImageName=image_name))
    image_gone = ("ResourceNotFound", f"Image with ARN {prefix}:image/{image_name} does not exist")
    expect_error(lambda: sm.describe_image_version(ImageName=image_name, Version=1), *image_gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
