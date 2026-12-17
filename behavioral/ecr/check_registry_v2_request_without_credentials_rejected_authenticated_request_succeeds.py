"""registry-v2-request-without-credentials-rejected-authenticated-request-succeeds."""
from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import tarfile
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

DOCKER_V2 = "application/vnd.docker.distribution.manifest.v2+json"
DOCKER_CONFIG = "application/vnd.docker.container.image.v1+json"
DOCKER_LAYER = "application/vnd.docker.image.rootfs.diff.tar.gzip"


def _repo_absent(ecr, name):
    try:
        ecr.describe_repositories(repositoryNames=[name])
    except ecr.exceptions.RepositoryNotFoundException:
        return True
    return False


def _create_repo(ecr, ctx, scenario, name=None, **kwargs):
    """CreateRepository + register a verified force-delete teardown; returns the repository dict."""
    name = name or ctx.unique_name("sim2real-behav-ecr-repo-")
    resp = ecr.create_repository(
        repositoryName=name, tags=[{"Key": "sim2real", "Value": scenario}], **kwargs
    )
    ctx.on_cleanup(lambda: _delete_repo_verified(ecr, name))
    return resp["repository"]


def _delete_repo_verified(ecr, name, timeout_s=60):
    """force=True is required: a repository holding images refuses a plain delete. ctx.on_cleanup
    swallows exceptions, so print before raising -- otherwise a failed delete leaks in silence."""
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ecr.exceptions.RepositoryNotFoundException:
        return
    except ClientError as exc:
        print(f"LEAK: delete_repository({name}, force=True) failed with {exc!r}")
        raise
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if _repo_absent(ecr, name):
            return
        time.sleep(1.0)
    print(f"LEAK: repository {name} still present {timeout_s}s after force delete")
    raise AssertionError(f"repository {name} still present {timeout_s}s after force delete")


def _sha256_digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _upload_layer(ecr, repo_name, data):
    """Single-part InitiateLayerUpload/UploadLayerPart/CompleteLayerUpload; returns (digest, size)."""
    digest = _sha256_digest(data)
    upload_id = ecr.initiate_layer_upload(repositoryName=repo_name)["uploadId"]
    ecr.upload_layer_part(
        repositoryName=repo_name, uploadId=upload_id,
        partFirstByte=0, partLastByte=len(data) - 1, layerPartBlob=data,
    )
    ecr.complete_layer_upload(
        repositoryName=repo_name, uploadId=upload_id, layerDigests=[digest]
    )
    return digest, len(data)


def _gzip_tar(entries):
    """A real OCI/docker rootfs layer: gzip(tar) built with stdlib only, deterministic bytes."""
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


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _http(method, url, headers=None, data=None):
    """Raw HTTP; returns (status, lowercased-headers, body). 3xx and 4xx/5xx are returned, not raised."""
    req = urllib.request.Request(url, method=method, data=data)
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    try:
        with _OPENER.open(req) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        body = exc.read() if hasattr(exc, "read") else b""
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, body


def _parse_challenge(header):
    """'Basic realm="x",service="y"' -> ("Basic", {"realm": "x", "service": "y"})."""
    scheme, _, rest = header.partition(" ")
    params = {}
    for part in rest.split(","):
        key, sep, value = part.partition("=")
        if sep:
            params[key.strip()] = value.strip().strip('"')
    return scheme, params


def _registry_host(ctx):
    """The target's registry base URL: GetAuthorizationToken's proxyEndpoint, on the target."""
    data = ctx.client("ecr").get_authorization_token()["authorizationData"][0]
    return ctx.endpoint_url(data["proxyEndpoint"].rstrip("/"))


def _basic_auth(ecr):
    """GetAuthorizationToken's authorizationToken is already base64('AWS:<password>'), so it is
    the HTTP Basic credential verbatim."""
    data = ecr.get_authorization_token()["authorizationData"][0]
    return {"Authorization": f"Basic {data['authorizationToken']}"}, data["proxyEndpoint"]


def _docker_manifest(config_digest, config_size, layer_digest, layer_size):
    return json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": DOCKER_V2,
            "config": {"mediaType": DOCKER_CONFIG, "size": config_size,
                       "digest": config_digest},
            "layers": [{"mediaType": DOCKER_LAYER, "size": layer_size,
                        "digest": layer_digest}],
        },
        sort_keys=True,
    )


def _image_config(diff_id):
    return json.dumps(
        {"architecture": "amd64", "os": "linux", "config": {}, "history": [],
         "rootfs": {"type": "layers", "diff_ids": [diff_id]}},
        sort_keys=True,
    ).encode()


CHECK = "registry-v2-request-without-credentials-rejected-authenticated-request-succeeds"
GROUP = 'overly-permissive'
SERVICES = ['ecr']


@tags(
    "axis:rejection",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
    "cap:c1",
)
def run(ctx) -> None:
    """A registry v2 manifest GET without credentials is refused 401 'Not Authorized' with a
    Basic challenge for the ECR realm and no manifest, one with a wrong password 400 with the
    exact DENIED document, while the GetAuthorizationToken credential returns the exact manifest."""
    ecr = ctx.client("ecr")
    registry = _registry_host(ctx)
    repo = _create_repo(ecr, ctx, "v2-anon-denied")["repositoryName"]

    layer_gz, layer_raw = _gzip_tar([("sim2real/hello.txt", b"ecr-v2-auth\n")])
    layer_digest, layer_size = _upload_layer(ecr, repo, layer_gz)
    config = _image_config(_sha256_digest(layer_raw))
    config_digest, config_size = _upload_layer(ecr, repo, config)
    manifest_str = _docker_manifest(config_digest, config_size, layer_digest, layer_size)
    ecr.put_image(repositoryName=repo, imageManifest=manifest_str, imageTag="v1")

    auth, _proxy = _basic_auth(ecr)
    url = f"{registry}/v2/{repo}/manifests/v1"

    # Positive control first: the barrier. Everything after this differs only by credential.
    auth_status, _auth_headers, auth_body = _http("GET", url, {**auth, "Accept": DOCKER_V2})
    assert auth_status == 200, (
        f"the authenticated pull failed, so no later refusal is evidence of authorization: "
        f"{auth_status!r} {auth_body[:300]!r}"
    )
    assert auth_body.decode() == manifest_str, (
        f"the authenticated pull returned different bytes than were pushed: {auth_body[:300]!r}"
    )

    # Break exactly one thing: remove the Authorization header.
    anon_status, anon_headers, anon_body = _http("GET", url, {"Accept": DOCKER_V2})
    assert anon_status == 401, (
        f"an unauthenticated registry pull was not refused: {anon_status!r} {anon_body[:300]!r}"
    )
    challenge = anon_headers.get("www-authenticate", "")
    scheme, params = _parse_challenge(challenge)
    assert scheme == "Basic", (
        f"the refusal carries no Basic challenge, so a client cannot learn how to authenticate: "
        f"{challenge!r}"
    )
    assert params.get("realm") == f"{registry}/" and set(params) == {"realm", "service"}, (
        f"the Basic challenge names the wrong realm or parameters: {challenge!r}"
    )
    assert params["service"] == "ecr.amazonaws.com", (
        f"the Basic challenge names the wrong service: {challenge!r}"
    )
    assert anon_body == b"Not Authorized\n", (
        f"the unauthenticated refusal body differs from the registry's: {anon_body[:300]!r}"
    )
    # Effect absent: no part of the image escaped through the refusal.
    assert manifest_str.encode() not in anon_body, (
        f"the 401 response body leaked the manifest it refused to serve: {anon_body[:300]!r}"
    )
    assert layer_digest.encode() not in anon_body, (
        f"the 401 response body leaked the layer digest: {anon_body[:300]!r}"
    )
    assert "docker-content-digest" not in anon_headers, (
        f"the refusal resolved the image anyway and reported its digest: "
        f"{anon_headers.get('docker-content-digest')!r}"
    )

    # Break a different single thing: a well-formed Basic credential with the wrong password.
    # The username half is exactly what a real token decodes to, so only the secret differs.
    decoded_user = base64.b64decode(
        ecr.get_authorization_token()["authorizationData"][0]["authorizationToken"]
    ).split(b":", 1)[0]
    assert decoded_user == b"AWS", (
        f"the authorization token no longer decodes to the AWS user half, so this leg would be "
        f"changing two things at once: {decoded_user!r}"
    )
    wrong = base64.b64encode(b"AWS:sim2real-not-a-valid-ecr-password").decode()
    bad_status, _bad_headers, bad_body = _http(
        "GET", url, {"Authorization": f"Basic {wrong}", "Accept": DOCKER_V2})
    assert bad_status == 400, (
        f"a wrong password was answered with {bad_status!r}: {bad_body[:300]!r}"
    )
    assert json.loads(bad_body) == {
        "errors": [{"code": "DENIED", "message": "Your Authorization Token is invalid."}]
    }, f"unexpected distribution error document for an invalid credential: {bad_body[:300]!r}"
    assert manifest_str.encode() not in bad_body, (
        f"the refusal for a bad credential leaked the manifest: {bad_body[:300]!r}"
    )

    # The unauthenticated refusal is not specific to one repository: the API root is guarded too,
    # which is what stops an anonymous client from even discovering the registry.
    root_status, root_headers, root_body = _http("GET", f"{registry}/v2/")
    assert root_status == 401, (
        f"the registry API root is reachable without credentials: {root_status!r} "
        f"{root_body[:300]!r}"
    )
    assert root_headers.get("www-authenticate") == challenge, (
        f"the API root refusal carries a different challenge than the manifest refusal: {root_headers!r}"
    )
    assert root_body == b"Not Authorized\n", (
        f"the API root refusal body differs from the registry's: {root_body[:300]!r}"
    )

    # Second positive control, after both refusals: the credential still works, so nothing the
    # refusals did poisoned the caller's access.
    again_status, _again_headers, again_body = _http(
        "GET", url, {**_basic_auth(ecr)[0], "Accept": DOCKER_V2})
    assert again_status == 200, (
        f"the authenticated pull stopped working after the refused attempts: {again_status!r} "
        f"{again_body[:300]!r}"
    )
    assert again_body.decode() == manifest_str, (
        f"the authenticated pull returned different bytes after the refused attempts: "
        f"{again_body[:300]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
