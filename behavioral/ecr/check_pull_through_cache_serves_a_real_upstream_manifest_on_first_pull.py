"""pull-through-cache-serves-a-real-upstream-manifest-on-first-pull."""
from __future__ import annotations

import gzip
import hashlib
import json
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

# ===== helpers =====

DOCKER_V2 = "application/vnd.docker.distribution.manifest.v2+json"
DOCKER_LIST = "application/vnd.docker.distribution.manifest.list.v2+json"
OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
OCI_INDEX = "application/vnd.oci.image.index.v1+json"

UPSTREAM_REPO = "docker/library/alpine"
UPSTREAM_TAG = "3.20"


def _error_code(fn):
    """The AWS (code, message) raised by fn(), or a loud failure if it unexpectedly SUCCEEDS."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response.get("Error", {}).get("Code"), exc.response.get("Error", {}).get("Message")
    raise AssertionError(f"expected a ClientError, but the call SUCCEEDED and returned {result!r}")


def _gone(fn, code):
    """Teardown only: True when fn() raised the resource's not-found `code`, False when it
    succeeded; any other error raises."""
    try:
        fn()
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == code:
            return True
        raise
    return False


def _delete_repo_verified(ecr, name, timeout_s=60):
    """force=True is required: a repository holding images refuses a plain delete. A
    cache-populated repository may never have been created, so absence is success."""
    if _gone(lambda: ecr.delete_repository(repositoryName=name, force=True),
             "RepositoryNotFoundException"):
        return
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if _gone(lambda: ecr.describe_repositories(repositoryNames=[name]),
                 "RepositoryNotFoundException"):
            return
        time.sleep(1.0)
    raise AssertionError(f"repository {name} still present {timeout_s}s after force delete")


def _drop_rule(ecr, prefix):
    """Idempotent teardown for the cache rule."""
    _gone(lambda: ecr.delete_pull_through_cache_rule(ecrRepositoryPrefix=prefix),
          "PullThroughCacheRuleNotFoundException")


def _sha256_digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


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


def _fetch_blob(ctx, registry, repo, digest, auth):
    """Blob GET is a 307 to presigned S3; follow it WITHOUT the Authorization header, exactly as
    a conforming client does -- forwarding it makes S3 answer InvalidArgument."""
    status, headers, body = _http("GET", f"{registry}/v2/{repo}/blobs/{digest}", auth)
    assert status == 307, f"blob GET for {digest} answered {status!r}: {body[:300]!r}"
    dl_status, _dl_headers, blob = _http("GET", ctx.endpoint_url(headers["location"]))
    assert dl_status == 200, f"presigned blob download for {digest} answered {dl_status!r}"
    return blob


# ===== end helpers =====

CHECK = "pull-through-cache-serves-a-real-upstream-manifest-on-first-pull"
GROUP = 'pull-through-cache'
SERVICES = ['ecr']


@tags("axis:happy-path", "concern:data-plane", "concern:e2e", "dp:endpoint", "plane:data", "cap:c1")
def run(ctx) -> None:
    """A pull-through cache rule makes ECR fetch a real upstream image on first pull: every served
    manifest and blob hashes to the digest its parent declared, and DescribeImages and BatchGetImage
    then report the cached image with the same manifest bytes in an auto-created repository."""
    ecr = ctx.client("ecr")
    registry = _registry_host(ctx)
    # ecrRepositoryPrefix is capped at 30 characters, which the suite's usual
    # 'sim2real-behav-ecr-' stem cannot fit alongside a unique suffix.
    prefix = ctx.unique_name("sim2real-ptc-")
    assert len(prefix) <= 30, f"the cache-rule prefix exceeds ECR's 30-character cap: {prefix!r}"
    cached_repo = f"{prefix}/{UPSTREAM_REPO}"

    rule = ecr.create_pull_through_cache_rule(
        ecrRepositoryPrefix=prefix,
        upstreamRegistryUrl="public.ecr.aws",
        upstreamRegistry="ecr-public",
    )
    # LIFO: register the rule teardown first so the repository teardown runs before it.
    ctx.on_cleanup(lambda: _drop_rule(ecr, prefix))
    ctx.on_cleanup(lambda: _delete_repo_verified(ecr, cached_repo))
    assert rule["ecrRepositoryPrefix"] == prefix, f"the rule was created under another prefix: {rule!r}"
    assert rule["upstreamRegistryUrl"] == "public.ecr.aws", (
        f"the rule points at the wrong upstream: {rule!r}"
    )

    validation = ecr.validate_pull_through_cache_rule(ecrRepositoryPrefix=prefix)
    assert validation["isValid"] is True, (
        f"the cache rule did not validate, so a later 404 would be about the rule and not about "
        f"the fetch: {validation!r}"
    )
    assert validation["failure"] == "", f"the rule validated with a failure reason: {validation!r}"

    # Nothing local exists yet: this is what makes the content below a fetch and not a read.
    account_id = ctx.client("sts").get_caller_identity()["Account"]
    code, message = _error_code(lambda: ecr.describe_repositories(repositoryNames=[cached_repo]))
    assert code == "RepositoryNotFoundException", (
        f"{cached_repo} already existed before the first pull: {code!r}"
    )
    expected_message = (
        f"The repository with name '{cached_repo}' does not exist in the registry with id "
        f"'{account_id}'"
    )
    assert message == expected_message, f"expected message {expected_message!r}, got {message!r}"

    accept = {"Accept": ", ".join([DOCKER_V2, OCI_MANIFEST, DOCKER_LIST, OCI_INDEX])}
    index_url = f"{registry}/v2/{cached_repo}/manifests/{UPSTREAM_TAG}"
    # The first pull populates the cache and can 404 briefly; bounded, and the token is refreshed
    # each attempt so a long poll cannot expire it.
    status, headers, index_body = None, {}, b""
    deadline = time.monotonic() + min(200.0, ctx.time_left() or 200.0)
    while True:
        auth, _proxy = _basic_auth(ecr)
        status, headers, index_body = _http("GET", index_url, {**auth, **accept})
        if status == 200 or time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert status == 200, (
        f"the pull-through cache never served the upstream manifest for "
        f"public.ecr.aws/{UPSTREAM_REPO}:{UPSTREAM_TAG}: {status!r} {index_body[:300]!r}"
    )
    assert headers.get("content-type") == OCI_INDEX, (
        f"the cache served the upstream tag as {headers.get('content-type')!r}; this upstream tag "
        f"is a multi-platform OCI index"
    )
    index = json.loads(index_body)
    assert index["schemaVersion"] == 2, f"the served index is not schema 2: {index!r}"
    assert index["mediaType"] == OCI_INDEX, (
        f"the index body declares {index.get('mediaType')!r}, disagreeing with its own "
        f"Content-Type"
    )
    children = [
        child for child in index["manifests"]
        if child.get("platform", {}).get("architecture") == "amd64"
        and child.get("platform", {}).get("os") == "linux"
    ]
    assert len(children) == 1, (
        f"the cached index does not name exactly one amd64/linux image: "
        f"{[c.get('platform') for c in index['manifests']]!r}"
    )
    child = children[0]

    # The platform manifest is a second upstream fetch, and its bytes must hash to the digest the
    # index declared for it. This is the assertion an emulator that never called upstream cannot
    # fabricate.
    auth, _proxy = _basic_auth(ecr)
    child_status, child_headers, child_body = _http(
        "GET", f"{registry}/v2/{cached_repo}/manifests/{child['digest']}",
        {**auth, **accept})
    assert child_status == 200, (
        f"the cache did not serve the platform manifest the index points at: {child_status!r} "
        f"{child_body[:300]!r}"
    )
    assert _sha256_digest(child_body) == child["digest"], (
        f"the served platform manifest hashes to {_sha256_digest(child_body)!r}, not the digest "
        f"the index declared ({child['digest']!r}); the cache did not store upstream content"
    )
    assert len(child_body) == child["size"], (
        f"the served platform manifest is {len(child_body)!r} bytes, the index declared "
        f"{child['size']!r}"
    )
    assert child_headers.get("content-type") == child["mediaType"], (
        f"the platform manifest is served as {child_headers.get('content-type')!r}, the index "
        f"declared {child['mediaType']!r}"
    )
    manifest = json.loads(child_body)
    assert manifest["schemaVersion"] == 2, f"the platform manifest is not schema 2: {manifest!r}"
    assert manifest["layers"], f"the cached manifest describes no layers: {manifest!r}"
    assert sum(layer["size"] for layer in manifest["layers"]) > 0, (
        f"the cached manifest describes no layer bytes: {manifest['layers']!r}"
    )

    # Every blob the manifest references, verified against the digest the manifest declared.
    for label, blob_ref in (
        [("config", manifest["config"])]
        + [(f"layer[{i}]", layer) for i, layer in enumerate(manifest["layers"])]
    ):
        blob = _fetch_blob(ctx, registry, cached_repo, blob_ref["digest"], _basic_auth(ecr)[0])
        assert _sha256_digest(blob) == blob_ref["digest"], (
            f"the cached {label} blob hashes to {_sha256_digest(blob)!r}, not the digest the "
            f"upstream manifest declared ({blob_ref['digest']!r})"
        )
        assert len(blob) == blob_ref["size"], (
            f"the cached {label} blob is {len(blob)!r} bytes, the manifest declared "
            f"{blob_ref['size']!r}"
        )
        if blob_ref["mediaType"].endswith("tar+gzip") or blob_ref["mediaType"].endswith("tar.gzip"):
            assert gzip.decompress(blob)[:1], (
                f"the cached {label} blob is declared gzipped but does not decompress to anything"
            )
    assert json.loads(
        _fetch_blob(ctx, registry, cached_repo, manifest["config"]["digest"], _basic_auth(ecr)[0])
    )["architecture"] == "amd64", (
        "the cached config blob is not the amd64 image config the index pointed at"
    )

    # The fetch really landed in a local repository the AWS API can see.
    described = ecr.describe_repositories(repositoryNames=[cached_repo])["repositories"][0]
    assert described["repositoryName"] == cached_repo, (
        f"the cache did not auto-create the local repository: {described!r}"
    )
    def _describe_cached():
        """DescribeImages raises ImageNotFoundException until the cache has registered the image."""
        try:
            return ecr.describe_images(
                repositoryName=cached_repo, imageIds=[{"imageDigest": child["digest"]}]
            )["imageDetails"]
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ImageNotFoundException":
                return []
            raise

    detail = None
    deadline = time.monotonic() + min(120.0, ctx.time_left() or 120.0)
    while True:
        found = _describe_cached()
        if found:
            detail = found[0]
            break
        if time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert detail is not None, (
        f"DescribeImages never reported the cached platform image {child['digest']!r} in "
        f"{cached_repo}"
    )
    assert detail["imageDigest"] == child["digest"], (
        f"DescribeImages reports a different digest than the index declared: {detail!r}"
    )
    assert detail["imageManifestMediaType"] == child["mediaType"], (
        f"the cached image lost its media type: {detail!r}"
    )
    fetched = ecr.batch_get_image(
        repositoryName=cached_repo, imageIds=[{"imageDigest": child["digest"]}])["images"][0]
    assert fetched["imageManifest"] == child_body.decode(), (
        f"BatchGetImage returns different manifest bytes than the registry endpoint served for the "
        f"cached image: {fetched['imageManifest'][:300]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
