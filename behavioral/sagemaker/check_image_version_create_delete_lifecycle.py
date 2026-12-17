"""image-version-create-delete-lifecycle."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "image-version-create-delete-lifecycle"
GROUP = "state-machine"
SERVICES = ["sagemaker"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateImage + CreateImageVersion produces a versioned resource; deleting the version
    then the image cascades correctly to a 404 on both."""
    sm = ctx.client("sagemaker")
    iam = ctx.client("iam")
    ecr = ctx.client("ecr")
    role_arn = _create_execution_role(ctx, iam)

    image_name, created_image = _create_image_surviving_role_propagation(ctx, sm, role_arn)
    image_arn = created_image["ImageArn"]

    # CreateImageVersion resolves BaseImage against ECR asynchronously (a fabricated,
    # unpullable URI -- and even AWS's own cross-account built-in algorithm registry --
    # lands ImageVersionStatus in CREATE_FAILED with "Access denied for resource",
    # empirically verified against real AWS). So BaseImage must be a real image this
    # account's own ECR can serve: push one directly over the OCI/Docker v2 registry
    # protocol (pure stdlib, no docker daemon needed).
    base_image = _push_minimal_base_image(ctx, ecr)
    version_token = ctx.unique_name("iv-token-")
    created_version = sm.create_image_version(
        ImageName=image_name, BaseImage=base_image, ClientToken=version_token
    )
    version_arn = created_version["ImageVersionArn"]

    described_version = _poll_until(
        lambda: sm.describe_image_version(ImageName=image_name),
        lambda r: r["ImageVersionStatus"] == "CREATED",
        timeout_s=60.0,
        interval_s=3.0,
    )
    assert described_version["ImageVersionArn"] == version_arn, (
        f"expected DescribeImageVersion to echo the created ARN {version_arn!r}, "
        f"got {described_version['ImageVersionArn']!r}"
    )
    assert described_version["BaseImage"] == base_image, (
        f"expected BaseImage {base_image!r}, got {described_version['BaseImage']!r}"
    )
    assert described_version["Version"] == 1, (
        f"expected the first image version to be numbered 1, got {described_version['Version']!r}"
    )

    described_image = sm.describe_image(ImageName=image_name)
    assert described_image["ImageArn"] == image_arn, (
        f"expected DescribeImage to still report ImageArn {image_arn!r} after the version was "
        f"created, got {described_image['ImageArn']!r}"
    )

    # DeleteImageVersion/DeleteImage are themselves asynchronous -- an immediate describe can
    # still see the record for a beat (empirically verified against real AWS), so the gone-check
    # is a bounded poll until the describe is refused, with the exact code and message asserted.
    sm.delete_image_version(ImageName=image_name, Version=1)
    version_code, version_message = _poll_until_refused(
        lambda: sm.describe_image_version(ImageName=image_name, Version=1),
        timeout_s=60.0,
        interval_s=3.0,
    )
    assert version_code == "ResourceNotFound", (
        f"expected DescribeImageVersion on a deleted version to fail with ResourceNotFound, "
        f"got {version_code!r}"
    )
    assert version_message == f"ImageVersion with ARN {version_arn} does not exist", (
        f"unexpected DescribeImageVersion not-found message: {version_message!r}"
    )

    sm.delete_image(ImageName=image_name)
    image_code, image_message = _poll_until_refused(
        lambda: sm.describe_image(ImageName=image_name),
        timeout_s=60.0,
        interval_s=3.0,
    )
    assert image_code == "ResourceNotFound", (
        f"expected DescribeImage on a deleted image to fail with ResourceNotFound, got {image_code!r}"
    )
    assert image_message == f"Image with ARN {image_arn} does not exist", (
        f"unexpected DescribeImage not-found message: {image_message!r}"
    )


DOCKER_V2 = "application/vnd.docker.distribution.manifest.v2+json"
DOCKER_CONFIG = "application/vnd.docker.container.image.v1+json"
DOCKER_LAYER = "application/vnd.docker.image.rootfs.diff.tar.gzip"


def _delete_image_if_present(ctx, image_name: str) -> None:
    sm = ctx.client("sagemaker")
    try:
        sm.delete_image_version(ImageName=image_name, Version=1)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFound":
            raise
    try:
        sm.delete_image(ImageName=image_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFound":
            raise


def _poll_until_refused(fn, *, timeout_s=60.0, interval_s=3.0):
    """Call fn until it raises a ClientError and return its (code, message); raise
    AssertionError if it keeps succeeding past the deadline."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
        except ClientError as err:
            return err.response["Error"]["Code"], err.response["Error"].get("Message")
        if time.monotonic() >= deadline:
            raise AssertionError(f"call kept succeeding for {timeout_s}s; expected it to be refused")
        time.sleep(interval_s)


def _sha256_digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _gzip_tar(entries):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for path, payload in entries:
            info = tarfile.TarInfo(name=path)
            info.size = len(payload)
            info.mtime = 0
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(payload))
    uncompressed = raw.getvalue()
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
        gz.write(uncompressed)
    return buf.getvalue(), uncompressed


def _image_config(diff_id: str) -> bytes:
    return json.dumps(
        {"architecture": "amd64", "os": "linux", "config": {}, "history": [],
         "rootfs": {"type": "layers", "diff_ids": [diff_id]}},
        sort_keys=True,
    ).encode()


def _docker_manifest(config_digest, config_size, layer_digest, layer_size) -> str:
    return json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": DOCKER_V2,
            "config": {"mediaType": DOCKER_CONFIG, "size": config_size, "digest": config_digest},
            "layers": [{"mediaType": DOCKER_LAYER, "size": layer_size, "digest": layer_digest}],
        },
        sort_keys=True,
    )


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _http(method, url, headers=None, data=None):
    req = urllib.request.Request(url, method=method, data=data)
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    try:
        with _OPENER.open(req) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        body = exc.read() if hasattr(exc, "read") else b""
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, body


def _absolute(ctx, base, location):
    """An upload session's Location on the target: a relative one joined onto the registry base."""
    if location.startswith("/"):
        return f"{base}{location}"
    return ctx.endpoint_url(location) if location else location


def _push_minimal_base_image(ctx, ecr) -> str:
    """Create a fresh ECR repo owned by this check and push a minimal, real, pullable image
    into it over the raw registry protocol; return its ECR URI for use as BaseImage."""
    repo_name = ctx.unique_name("sim2real-sm-image-base-")
    repo_uri = ecr.create_repository(
        repositoryName=repo_name, tags=[{"Key": "sim2real-check", "Value": CHECK}]
    )["repository"]["repositoryUri"]
    ctx.on_cleanup(lambda: _delete_repo(ecr, repo_name))

    data = ecr.get_authorization_token()["authorizationData"][0]
    auth = {"Authorization": f"Basic {data['authorizationToken']}"}
    # The registry is the proxyEndpoint the target published; ctx.endpoint_url keeps it on the target.
    base = ctx.endpoint_url(data["proxyEndpoint"]).rstrip("/")

    layer_gz, layer_raw = _gzip_tar([("sim2real/base.txt", b"sim2real-sm-image-base\n")])
    layer_digest, layer_size = _sha256_digest(layer_gz), len(layer_gz)
    config = _image_config(_sha256_digest(layer_raw))
    config_digest, config_size = _sha256_digest(config), len(config)

    for label, blob, digest in (("layer", layer_gz, layer_digest), ("config", config, config_digest)):
        start_status, start_headers, start_body = _http(
            "POST", f"{base}/v2/{repo_name}/blobs/uploads/", auth, data=b""
        )
        assert start_status == 202, (
            f"could not open an upload session for the {label} blob: {start_status!r} "
            f"{start_body[:300]!r}"
        )
        session = _absolute(ctx, base, start_headers.get("location") or "")
        sep = "&" if "?" in session else "?"
        put_status, _put_headers, put_body = _http(
            "PUT", f"{session}{sep}digest={digest}",
            {**auth, "Content-Type": "application/octet-stream"}, data=blob,
        )
        assert put_status == 201, f"{label} blob PUT was refused: {put_status!r} {put_body[:300]!r}"

    manifest_str = _docker_manifest(config_digest, config_size, layer_digest, layer_size)
    m_status, _m_headers, m_body = _http(
        "PUT", f"{base}/v2/{repo_name}/manifests/latest",
        {**auth, "Content-Type": DOCKER_V2}, data=manifest_str.encode(),
    )
    assert m_status == 201, f"manifest PUT was refused: {m_status!r} {m_body[:300]!r}"

    return f"{repo_uri}:latest"


def _delete_repo(ecr, name: str) -> None:
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=3.0):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"condition not met within {timeout_s}s (last value: {last!r})")


def _create_execution_role(ctx, iam):
    """The role's trust policy alone is not enough: SageMaker assumes this role to resolve
    CreateImageVersion's BaseImage against ECR, so without an attached permissions policy the
    pull comes back "Access denied for resource" regardless of whether the image is real
    (empirically verified against real AWS)."""
    role_name = ctx.unique_name("sim2real-sm-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "sagemaker.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real-check", "Value": CHECK}],
    )
    role_arn = role["Role"]["Arn"]
    policy_arn = "arn:aws:iam::aws:policy/AmazonSageMakerFullAccess"
    iam.attach_role_policy(RoleName=role_name, PolicyArn=policy_arn)

    def _cleanup():
        try:
            iam.detach_role_policy(RoleName=role_name, PolicyArn=policy_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        try:
            iam.delete_role(RoleName=role_name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_cleanup)
    return role_arn


def _create_image_surviving_role_propagation(ctx, sm, role_arn, overall_timeout_s: float = 180.0):
    """CreateImage can return 200 before IAM's AssumeRolePolicyDocument has propagated to
    SageMaker's backend; the image then lands in CREATE_FAILED with a role-assumption
    FailureReason moments later, well inside a 60s poll. Retry the whole create against a
    fresh image name (the failed one is not reusable) until IAM catches up or the budget
    runs out; any other failure reason is a real defect and is raised immediately."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + overall_timeout_s
    while True:
        name = ctx.unique_name("sim2real-sm-image-")
        created = _retry_role_propagation(
            lambda _name=name: sm.create_image(
                ImageName=_name,
                RoleArn=role_arn,
                Tags=[{"Key": "sim2real-check", "Value": CHECK}],
            )
        )
        ctx.on_cleanup(lambda _name=name: _delete_image_if_present(ctx, _name))
        settled = _poll_until(
            lambda _name=name: sm.describe_image(ImageName=_name),
            lambda r: r["ImageStatus"] in ("CREATED", "CREATE_FAILED"),
            timeout_s=60.0,
            interval_s=3.0,
        )
        status = settled["ImageStatus"]
        if status == "CREATED":
            return name, created
        reason = settled.get("FailureReason", "")
        if "assume role" not in reason.lower() or time.monotonic() >= deadline:
            raise AssertionError(
                f"CreateImage for {name!r} did not reach CREATED "
                f"(status={status!r}, reason={reason!r})"
            )
        try:
            sm.delete_image(ImageName=name)
        except ClientError:
            pass
        time.sleep(5.0)


def _retry_role_propagation(fn, timeout_s: float = 60.0, interval_s: float = 5.0):
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    last_err = None
    while time.monotonic() < deadline:
        try:
            return fn()
        except ClientError as err:
            code = err.response["Error"]["Code"]
            message = err.response["Error"].get("Message", "")
            if code == "ValidationException" and "role" in message.lower():
                last_err = err
                time.sleep(interval_s)
                continue
            raise
    if last_err is not None:
        raise last_err
    raise AssertionError("role propagation retry loop exited without a result")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
