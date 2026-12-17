"""registry-v2-tags-list-agrees-with-list-images-and-follows-a-retag."""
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

from botocore.exceptions import ClientError

from behavioral_harness import tags

# GET /v2/<name>/tags/list answers {"name", "tags"} with the tag set ListImages reports; order is
# observed, not asserted. `?n=<k>` must cap the page at k tags, and when a Link header is present the
# chained pages must union to the full set. A missing repository answers 404 NAME_UNKNOWN.


DOCKER_V2 = "application/vnd.docker.distribution.manifest.v2+json"
DOCKER_CONFIG = "application/vnd.docker.container.image.v1+json"
DOCKER_LAYER = "application/vnd.docker.image.rootfs.diff.tar.gzip"

TAG_NAMES = ("alpha", "beta", "gamma")


def _client_error(fn):
    try:
        result = fn()
    except ClientError as exc:
        return exc.response.get("Error", {})
    raise AssertionError(f"real AWS refuses this call, but it SUCCEEDED and returned {result!r}")


def _poll_until(probe, predicate, *, timeout_s, interval_s, description):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not observed within {timeout_s}s; last saw {last!r}")


def _sha256_digest(data):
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


def _create_repo(ecr, ctx, scenario, **kwargs):
    name = ctx.unique_name("sim2real-behav-ecr-repo-")
    resp = ecr.create_repository(
        repositoryName=name, tags=[{"Key": "sim2real", "Value": scenario}], **kwargs
    )
    ctx.on_cleanup(lambda: _delete_repo_verified(ecr, name))
    return resp["repository"]


def _delete_repo_verified(ecr, name, timeout_s=45):
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code")
        if code == "RepositoryNotFoundException":
            return
        print(f"LEAK: delete_repository({name}, force=True) failed with {code!r}")
        raise AssertionError(f"could not delete repository {name}: {code!r}") from exc
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            ecr.describe_repositories(repositoryNames=[name])
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "RepositoryNotFoundException":
                return
            raise
        time.sleep(1.0)
    print(f"LEAK: repository {name} still present {timeout_s}s after force delete")
    raise AssertionError(f"repository {name} still present {timeout_s}s after force delete")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _http(method, url, headers=None, data=None):
    req = urllib.request.Request(url, method=method, data=data)
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    try:
        with _OPENER.open(req, timeout=60) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        body = exc.read() if hasattr(exc, "read") else b""
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, body
    except urllib.error.URLError as exc:
        raise AssertionError(f"the ECR registry endpoint {url} is unreachable: {exc}") from exc


def _registry_host(ctx):
    """The target's registry base URL: GetAuthorizationToken's proxyEndpoint, on the target."""
    data = ctx.client("ecr").get_authorization_token()["authorizationData"][0]
    return ctx.endpoint_url(data["proxyEndpoint"].rstrip("/"))


def _basic_auth(ecr):
    data = ecr.get_authorization_token()["authorizationData"][0]
    return {"Authorization": f"Basic {data['authorizationToken']}"}


def _absolute(ctx, registry, location):
    if location.startswith("/"):
        return f"{registry}{location}"
    return ctx.endpoint_url(location) if location else location


def _push_blob_over_v2(ctx, registry, repo, auth, blob, digest):
    status, headers, body = _http("POST", f"{registry}/v2/{repo}/blobs/uploads/", auth,
                                  data=b"")
    assert status == 202, (
        f"the registry refused to open an upload session for {digest}: {status!r} {body[:300]!r}"
    )
    session = _absolute(ctx, registry, headers.get("location") or "")
    parsed = urllib.parse.urlsplit(session)
    separator = "&" if parsed.query else "?"
    put_status, _put_headers, put_body = _http(
        "PUT", f"{session}{separator}digest={digest}",
        {**auth, "Content-Type": "application/octet-stream"}, data=blob)
    assert put_status == 201, (
        f"the monolithic PUT of blob {digest} was refused: {put_status!r} {put_body[:300]!r}"
    )


def _image_config(diff_id, marker):
    return json.dumps(
        {
            "architecture": "amd64",
            "os": "linux",
            "config": {},
            "history": [{"created_by": f"sim2real {marker}"}],
            "rootfs": {"type": "layers", "diff_ids": [diff_id]},
        },
        sort_keys=True,
    ).encode()


def _docker_manifest(config_digest, config_size, layer_digest, layer_size):
    return json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": DOCKER_V2,
            "config": {"mediaType": DOCKER_CONFIG, "size": config_size, "digest": config_digest},
            "layers": [{"mediaType": DOCKER_LAYER, "size": layer_size, "digest": layer_digest}],
        },
        sort_keys=True,
    )


def _tags_list(registry, repo, auth, query=""):
    """GET /v2/<name>/tags/list; returns (parsed_body, headers). Hard-subscripts `tags` so a target
    that omits the member fails loudly instead of degrading to no assertion."""
    url = f"{registry}/v2/{repo}/tags/list{query}"
    status, headers, body = _http("GET", url, auth)
    assert status == 200, (
        f"GET {url} returned HTTP {status!r}: {body[:300]!r}. The OCI distribution tag listing is "
        f"how skopeo, crane, oras and every scanner enumerate a repository"
    )
    parsed = json.loads(body)
    assert isinstance(parsed["tags"], list), (
        f"the tag listing's 'tags' member is {parsed.get('tags')!r}, expected a list"
    )
    return parsed, headers


def _next_link(ctx, registry, headers):
    """RFC 5988 Link header, rel=next, as the distribution spec uses for tag pagination."""
    link = headers.get("link")
    if not link:
        return None
    for part in link.split(","):
        segments = part.split(";")
        if any('rel="next"' in s.replace(" ", "").replace("'", '"') for s in segments[1:]):
            return _absolute(ctx, registry, segments[0].strip().strip("<>"))
    return None


def _distribution_error(body):
    """The first distribution-spec error as (code, message)."""
    error = json.loads(body)["errors"][0]
    return error.get("code"), error.get("message")


CHECK = "registry-v2-tags-list-agrees-with-list-images-and-follows-a-retag"
GROUP = "image-data-plane"
SERVICES = ["ecr"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """GET /v2/<name>/tags/list enumerates exactly the tags ListImages reports, keeps the tag after it is
    moved to another digest, and drops it once BatchDeleteImage removes it, so the AWS API and the
    distribution endpoint share one tag namespace."""
    ecr = ctx.client("ecr")
    registry = _registry_host(ctx)
    repo = _create_repo(ecr, ctx, "v2-tags-list")["repositoryName"]
    auth = _basic_auth(ecr)

    layer_gz, layer_raw = _gzip_tar([("sim2real/tags-list.txt", b"ecr-v2-tags-list\n")])
    layer_digest, layer_size = _sha256_digest(layer_gz), len(layer_gz)
    diff_id = _sha256_digest(layer_raw)
    _push_blob_over_v2(ctx, registry, repo, auth, layer_gz, layer_digest)

    # One distinct image per tag, so a tag is genuinely a pointer at distinct content.
    digest_by_tag = {}
    for tag in TAG_NAMES:
        config = _image_config(diff_id, tag)
        config_digest, config_size = _sha256_digest(config), len(config)
        _push_blob_over_v2(ctx, registry, repo, auth, config, config_digest)
        manifest = _docker_manifest(config_digest, config_size, layer_digest, layer_size)
        put = ecr.put_image(
            repositoryName=repo,
            imageManifest=manifest,
            imageManifestMediaType=DOCKER_V2,
            imageTag=tag,
        )
        digest_by_tag[tag] = put["image"]["imageId"]["imageDigest"]
        assert digest_by_tag[tag] == _sha256_digest(manifest.encode()), (
            f"PutImage minted {digest_by_tag[tag]!r} for tag {tag!r} whose manifest bytes hash to "
            f"{_sha256_digest(manifest.encode())!r}"
        )
    assert len(set(digest_by_tag.values())) == len(TAG_NAMES), (
        f"the three tags resolve to {len(set(digest_by_tag.values()))} distinct digests; each tag "
        f"must point at distinct content for a tag move to be observable"
    )

    aws_tags = {
        i["imageTag"] for i in ecr.list_images(repositoryName=repo)["imageIds"] if i.get("imageTag")
    }
    assert aws_tags == set(TAG_NAMES), (
        f"ListImages reports tags {sorted(aws_tags)}, expected {sorted(TAG_NAMES)}; the AWS-side "
        f"baseline is wrong so no cross-protocol comparison is possible"
    )

    # --- Leg 1: cross-protocol agreement on the full listing.
    listing, _headers = _tags_list(registry, repo, auth)
    assert listing["name"] == repo, (
        f"the tag listing names repository {listing.get('name')!r}, expected {repo!r}"
    )
    assert set(listing["tags"]) == aws_tags, (
        f"the distribution endpoint enumerates {sorted(listing['tags'])} but ListImages reports "
        f"{sorted(aws_tags)}; the two protocols are reading different tag indexes"
    )
    assert len(listing["tags"]) == len(set(listing["tags"])), (
        f"the tag listing repeats a tag: {listing['tags']!r}"
    )
    # ORDER is observed, never asserted: ECR's ordering is unspecified and a guessed rule that turns
    # out wrong would fail a correct target.
    print(
        f"OBSERVED tags/list order for {repo}: {listing['tags']!r} "
        f"(sorted={listing['tags'] == sorted(listing['tags'])})"
    )

    # --- Leg 2: `?n=` truncation, and the Link chain when the registry offers one.
    page, page_headers = _tags_list(registry, repo, auth, query="?n=1")
    assert len(page["tags"]) <= 1, (
        f"tags/list?n=1 returned {len(page['tags'])} tags ({page['tags']!r}); the distribution spec "
        f"caps a page at n entries, and a client that trusts n will mis-paginate a large repository"
    )
    seen = set(page["tags"])
    next_url = _next_link(ctx, registry, page_headers)
    followed = 0
    while next_url is not None and followed < 10:
        status, headers, body = _http("GET", next_url, auth)
        assert status == 200, (
            f"following the tag listing's Link rel=next to {next_url} returned HTTP {status!r}: "
            f"{body[:300]!r}"
        )
        chunk = json.loads(body)["tags"]
        assert not (seen & set(chunk)), (
            f"the tag pagination chain repeated {sorted(seen & set(chunk))}; a client following it "
            f"would enumerate duplicates and never terminate reliably"
        )
        seen.update(chunk)
        next_url = _next_link(ctx, registry, headers)
        followed += 1
    assert next_url is None, (
        f"the tag pagination chain did not terminate within 10 pages for a repository with "
        f"{len(TAG_NAMES)} tags; the last Link was {next_url!r}"
    )
    assert seen == aws_tags, (
        f"walking the tag listing page by page enumerated {sorted(seen)}, but the repository holds "
        f"{sorted(aws_tags)}; pagination loses or invents tags"
    )

    # --- Leg 3: a tag MOVE. The set is unchanged; the resolution is not; both protocols agree.
    config = _image_config(diff_id, "alpha-moved")
    config_digest, config_size = _sha256_digest(config), len(config)
    _push_blob_over_v2(ctx, registry, repo, auth, config, config_digest)
    moved_manifest = _docker_manifest(config_digest, config_size, layer_digest, layer_size)
    moved_digest = _sha256_digest(moved_manifest.encode())
    assert moved_digest not in set(digest_by_tag.values()), (
        f"the replacement manifest hashes to {moved_digest!r}, which is already tagged; the move "
        f"would not be a move"
    )
    ecr.put_image(
        repositoryName=repo,
        imageManifest=moved_manifest,
        imageManifestMediaType=DOCKER_V2,
        imageTag="alpha",
    )
    after_move, _ = _tags_list(registry, repo, auth)
    assert set(after_move["tags"]) == aws_tags, (
        f"moving a tag changed the tag SET to {sorted(after_move['tags'])}, expected the unchanged "
        f"{sorted(aws_tags)}"
    )
    m_status, m_headers, m_body = _http(
        "HEAD", f"{registry}/v2/{repo}/manifests/alpha", {**auth, "Accept": DOCKER_V2})
    assert m_status == 200, f"HEAD on the moved tag failed: {m_status!r} {m_body[:200]!r}"
    assert m_headers.get("docker-content-digest") == moved_digest, (
        f"after the tag move, the distribution endpoint resolves 'alpha' to "
        f"{m_headers.get('docker-content-digest')!r}; the AWS API moved it to {moved_digest!r}. A "
        f"tag listing that stays correct while the resolve goes stale is exactly the failure mode "
        f"this leg exists to catch"
    )
    aws_resolved = ecr.batch_get_image(
        repositoryName=repo, imageIds=[{"imageTag": "alpha"}]
    )["images"][0]["imageId"]["imageDigest"]
    assert aws_resolved == moved_digest, (
        f"BatchGetImage resolves 'alpha' to {aws_resolved!r}, expected {moved_digest!r}"
    )

    # --- Leg 4: deleting a tag removes it from the listing (bounded retry, never a sleep).
    deleted = ecr.batch_delete_image(repositoryName=repo, imageIds=[{"imageTag": "gamma"}])
    assert deleted.get("failures", []) == [], (
        f"BatchDeleteImage could not remove tag 'gamma': {deleted.get('failures')!r}"
    )
    expected_after_delete = aws_tags - {"gamma"}
    final = _poll_until(
        lambda: set(_tags_list(registry, repo, auth)[0]["tags"]),
        lambda seen_tags: seen_tags == expected_after_delete,
        timeout_s=60,
        interval_s=2.0,
        description=(
            f"the distribution tag listing converging to {sorted(expected_after_delete)} after "
            f"BatchDeleteImage removed 'gamma'"
        ),
    )
    assert final == expected_after_delete, (
        f"the tag listing settled on {sorted(final)}, expected {sorted(expected_after_delete)}"
    )
    g_status, _g_headers, g_body = _http(
        "GET", f"{registry}/v2/{repo}/manifests/gamma", {**auth, "Accept": DOCKER_V2})
    assert g_status == 404, (
        f"the deleted tag 'gamma' still resolves over /v2/ with HTTP {g_status!r}: {g_body[:300]!r}"
    )
    expected_g = ("MANIFEST_UNKNOWN", "Requested image not found")
    assert _distribution_error(g_body) == expected_g, (
        f"the distribution error for a deleted tag is {_distribution_error(g_body)!r}, "
        f"expected {expected_g!r}"
    )

    # --- Leg 5: the listing is scoped to real repositories. Positive control is every leg above.
    absent_repo = ctx.unique_name("sim2real-behav-ecr-absent-")
    absent_error = _client_error(
        lambda: ecr.describe_repositories(repositoryNames=[absent_repo])
    )
    absent_message = (
        f"The repository with name '{absent_repo}' does not exist in the registry with id "
        f"'{ctx.account}'"
    )
    assert absent_error.get("Code") == "RepositoryNotFoundException", (
        f"the AWS API answered {absent_error!r} for a repository name that was never created; the "
        f"/v2/ leg below would not be about an absent repository"
    )
    assert absent_error.get("Message") == absent_message, absent_error
    a_status, _a_headers, a_body = _http(
        "GET", f"{registry}/v2/{absent_repo}/tags/list", auth)
    assert a_status == 404, (
        f"tags/list on a repository that does not exist returned HTTP {a_status!r}: "
        f"{a_body[:300]!r}"
    )
    expected_a = ("NAME_UNKNOWN", absent_message)
    assert _distribution_error(a_body) == expected_a, (
        f"the distribution error for an absent repository is {_distribution_error(a_body)!r}, "
        f"expected {expected_a!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
