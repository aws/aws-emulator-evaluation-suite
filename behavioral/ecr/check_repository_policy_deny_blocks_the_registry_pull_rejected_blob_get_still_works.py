"""repository-policy-deny-blocks-the-registry-pull-rejected-blob-get-still-works."""
from __future__ import annotations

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


def _client_error(fn):
    """Call fn(); return its (error code, error message). An unexpected SUCCESS raises."""
    try:
        result = fn()
    except ClientError as exc:
        error = exc.response.get("Error", {})
        return error.get("Code"), error.get("Message")
    raise AssertionError(f"expected a ClientError, but the call SUCCEEDED and returned {result!r}")


def _code_of(exc):
    return exc.response.get("Error", {}).get("Code")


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
    except ClientError as exc:
        code = _code_of(exc)
        if code == "RepositoryNotFoundException":
            return
        print(f"LEAK: delete_repository({name}, force=True) failed with {code!r}")
        raise AssertionError(f"could not delete repository {name}: {code!r}") from exc
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            ecr.describe_repositories(repositoryNames=[name])
        except ClientError as exc:
            if _code_of(exc) == "RepositoryNotFoundException":
                return
            raise
        time.sleep(1.0)
    print(f"LEAK: repository {name} still present {timeout_s}s after force delete")
    raise AssertionError(f"repository {name} still present {timeout_s}s after force delete")


def _drop_policy(ecr, name):
    """Idempotent teardown: removing an already-absent policy is not an error worth failing on."""
    try:
        ecr.delete_repository_policy(repositoryName=name)
    except ClientError as exc:
        code = _code_of(exc)
        if code in ("RepositoryPolicyNotFoundException", "RepositoryNotFoundException"):
            return
        print(f"LEAK: could not remove the repository policy from {name}: {code!r}")
        raise AssertionError(f"could not remove the repository policy from {name}: {code!r}") from exc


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


def _deny(action):
    """An ECR repository policy carries NO Resource element -- it is implicitly scoped to the
    repository it is attached to, and real AWS refuses any statement carrying one."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Sid": "sim2realDenyOneAction", "Effect": "Deny",
                       "Principal": {"AWS": "*"}, "Action": action}],
    })


def _poll_registry(url, headers, ecr, want_status, attempts=20, delay=3.0):
    """Poll a registry route until it reaches want_status. A repository policy takes effect within
    a bounded window, and the token is refreshed each attempt so a long poll cannot expire it.
    Returns the final (status, headers, body) whatever it is -- the caller asserts, never this."""
    status, hdrs, body = None, {}, b""
    for _attempt in range(attempts):
        auth, _proxy = _basic_auth(ecr)
        status, hdrs, body = _http("GET", url, {**auth, **headers})
        if status == want_status:
            return status, hdrs, body
        time.sleep(delay)
    return status, hdrs, body


CHECK = "repository-policy-deny-blocks-the-registry-pull-rejected-blob-get-still-works"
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
    """A repository policy denying ecr:BatchGetImage makes the registry v2 manifest GET answer
    403 DENIED with the exact message while the blob GET still serves, a Deny on
    GetDownloadUrlForLayer does the reverse, and deleting each policy restores both routes."""
    ecr = ctx.client("ecr")
    registry = _registry_host(ctx)
    created = _create_repo(ecr, ctx, "policy-deny-registry-pull")
    repo, repo_arn = created["repositoryName"], created["repositoryArn"]
    caller_arn = ctx.client("sts").get_caller_identity()["Arn"]

    layer_gz, layer_raw = _gzip_tar([("sim2real/hello.txt", b"ecr-policy-deny-pull\n")])
    layer_digest, layer_size = _upload_layer(ecr, repo, layer_gz)
    config = _image_config(_sha256_digest(layer_raw))
    config_digest, config_size = _upload_layer(ecr, repo, config)
    manifest_str = _docker_manifest(config_digest, config_size, layer_digest, layer_size)
    ecr.put_image(repositoryName=repo, imageManifest=manifest_str, imageTag="v1")

    manifest_url = f"{registry}/v2/{repo}/manifests/v1"
    blob_url = f"{registry}/v2/{repo}/blobs/{layer_digest}"
    accept = {"Accept": DOCKER_V2}
    auth, _proxy = _basic_auth(ecr)

    # Baseline for BOTH routes, before any policy exists. Without this a later 403 is not evidence.
    base_status, _bh, base_body = _http("GET", manifest_url, {**auth, **accept})
    assert base_status == 200, (
        f"the manifest pull never worked, so a denial would not be evidence: {base_status!r} "
        f"{base_body[:300]!r}"
    )
    assert base_body.decode() == manifest_str, (
        f"the baseline manifest pull returned unexpected bytes: {base_body[:300]!r}"
    )
    base_blob_status, base_blob_headers, _bb = _http("GET", blob_url, auth)
    assert base_blob_status == 307, (
        f"the baseline blob pull did not redirect: {base_blob_status!r}"
    )
    _dl, _dlh, baseline_blob = _http("GET", ctx.endpoint_url(base_blob_headers["location"]))
    assert _sha256_digest(baseline_blob) == layer_digest, (
        f"the baseline blob does not hash to its digest: {_sha256_digest(baseline_blob)!r}"
    )
    policy_code, policy_message = _client_error(
        lambda: ecr.get_repository_policy(repositoryName=repo)
    )
    assert policy_code == "RepositoryPolicyNotFoundException", "a brand-new repository must have no repository policy"
    assert policy_message == (
        f"Repository policy does not exist for the repository with name '{repo}' "
        f"in the registry with id '{ctx.account}'"
    ), policy_message

    # ---- Leg 1: break exactly one thing -- Deny ecr:BatchGetImage ----
    ctx.on_cleanup(lambda: _drop_policy(ecr, repo))
    put = ecr.set_repository_policy(repositoryName=repo, policyText=_deny("ecr:BatchGetImage"))
    assert json.loads(put["policyText"])["Statement"][0]["Effect"] == "Deny", (
        f"SetRepositoryPolicy did not round-trip the Deny statement: {put['policyText']!r}"
    )

    denied_status, _dh, denied_body = _poll_registry(manifest_url, accept, ecr, 403)
    assert denied_status == 403, (
        f"the explicit Deny on ecr:BatchGetImage was not enforced on the registry manifest pull: "
        f"{denied_status!r} {denied_body[:300]!r}"
    )
    assert json.loads(denied_body)["errors"][0]["code"] == "DENIED", (
        f"unexpected distribution error code for a policy-denied manifest pull: "
        f"{denied_body[:300]!r}"
    )
    denied_message = json.loads(denied_body)["errors"][0].get("message")
    assert denied_message == (
        f"User: {caller_arn} is not authorized to perform: ecr:BatchGetImage on resource: "
        f"{repo_arn} with an explicit deny in a resource-based policy"
    ), denied_message
    assert manifest_str.encode() not in denied_body, (
        f"the refusal leaked the manifest it declined to serve: {denied_body[:300]!r}"
    )
    # The same denial through the AWS API, so the two protocols agree on the decision.
    api_code, api_message = _client_error(lambda: ecr.batch_get_image(
        repositoryName=repo, imageIds=[{"imageTag": "v1"}]))
    assert api_code == "AccessDeniedException", (
        "the AWS API did not enforce the same Deny that the registry endpoint enforced"
    )
    assert api_message == (
        f"User: {caller_arn} is not authorized to perform: ecr:BatchGetImage on resource: "
        f"{repo_arn} with an explicit deny in a resource-based policy"
    ), api_message
    # Positive control under the SAME policy: the blob route authorises against a different action.
    blob_status, blob_headers, blob_body = _http("GET", blob_url, _basic_auth(ecr)[0])
    assert blob_status == 307, (
        f"the Deny on ecr:BatchGetImage leaked onto the blob path: {blob_status!r} "
        f"{blob_body[:300]!r}"
    )
    _dl2, _dlh2, blob = _http("GET", ctx.endpoint_url(blob_headers["location"]))
    assert _sha256_digest(blob) == layer_digest, (
        f"the blob served under the manifest Deny does not hash to its digest: "
        f"{_sha256_digest(blob)!r} != {layer_digest!r}"
    )
    assert gzip.decompress(blob) == layer_raw, (
        "the blob served under the manifest Deny does not gunzip to the uploaded tar"
    )
    # Restore control: removing the policy restores the denied route.
    ecr.delete_repository_policy(repositoryName=repo)
    restored_status, _rh, restored_body = _poll_registry(manifest_url, accept, ecr, 200)
    assert restored_status == 200, (
        f"the manifest pull did not recover after DeleteRepositoryPolicy: {restored_status!r} "
        f"{restored_body[:300]!r}"
    )
    assert restored_body.decode() == manifest_str, (
        f"the manifest pull recovered but serves different bytes: {restored_body[:300]!r}"
    )

    # ---- Leg 2: break exactly one DIFFERENT thing -- Deny ecr:GetDownloadUrlForLayer ----
    ecr.set_repository_policy(
        repositoryName=repo, policyText=_deny("ecr:GetDownloadUrlForLayer"))
    blob_denied_status, _bdh, blob_denied_body = _poll_registry(blob_url, {}, ecr, 403)
    assert blob_denied_status == 403, (
        f"the explicit Deny on ecr:GetDownloadUrlForLayer was not enforced on the registry blob "
        f"pull: {blob_denied_status!r} {blob_denied_body[:300]!r}"
    )
    assert json.loads(blob_denied_body)["errors"][0]["code"] == "DENIED", (
        f"unexpected distribution error code for a policy-denied blob pull: "
        f"{blob_denied_body[:300]!r}"
    )
    blob_denied_message = json.loads(blob_denied_body)["errors"][0].get("message")
    assert blob_denied_message == (
        f"User: {caller_arn} is not authorized to perform: ecr:GetDownloadUrlForLayer on resource: "
        f"{repo_arn} with an explicit deny in a resource-based policy"
    ), blob_denied_message
    # Positive control under the SAME policy: the manifest route is untouched, which is what makes
    # the two denials orthogonal rather than 'the repository broke'.
    manifest_ok_status, _mh, manifest_ok_body = _http(
        "GET", manifest_url, {**_basic_auth(ecr)[0], **accept})
    assert manifest_ok_status == 200, (
        f"the Deny on ecr:GetDownloadUrlForLayer leaked onto the manifest path: "
        f"{manifest_ok_status!r} {manifest_ok_body[:300]!r}"
    )
    assert manifest_ok_body.decode() == manifest_str, (
        f"the manifest served under the blob Deny differs from the pushed one: "
        f"{manifest_ok_body[:300]!r}"
    )
    # Restore control for the second leg too.
    ecr.delete_repository_policy(repositoryName=repo)
    blob_restored_status, blob_restored_headers, blob_restored_body = _poll_registry(
        blob_url, {}, ecr, 307)
    assert blob_restored_status == 307, (
        f"the blob pull did not recover after DeleteRepositoryPolicy: {blob_restored_status!r} "
        f"{blob_restored_body[:300]!r}"
    )
    _dl3, _dlh3, final_blob = _http("GET", ctx.endpoint_url(blob_restored_headers["location"]))
    assert final_blob == baseline_blob, (
        f"the recovered blob differs from the one served before any policy existed: "
        f"{_sha256_digest(final_blob)!r} != {_sha256_digest(baseline_blob)!r}"
    )
    policy_code, policy_message = _client_error(
        lambda: ecr.get_repository_policy(repositoryName=repo)
    )
    assert policy_code == "RepositoryPolicyNotFoundException", "the policy is still readable after DeleteRepositoryPolicy"
    assert policy_message == (
        f"Repository policy does not exist for the repository with name '{repo}' "
        f"in the registry with id '{ctx.account}'"
    ), policy_message


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
