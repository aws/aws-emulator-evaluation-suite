"""registry-v2-tags-list-and-head-manifest-agree-with-the-control-plane."""
from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.error
import urllib.request

from behavioral_harness import tags

CHECK = "registry-v2-tags-list-and-head-manifest-agree-with-the-control-plane"
GROUP = "registry-data-plane"
SERVICES = ["ecr-public"]

# An anonymous OCI Distribution v2 tags/list returns exactly the tags DescribeImageTags reports, and
# HEAD of a manifest answers with an empty body whose Docker-Content-Digest and Content-Length match
# the pushed bytes; HEAD of a never-pushed tag answers 404. Tag visibility is polled to a deadline.

OCI_MANIFEST_MEDIA_TYPE = "application/vnd.oci.image.manifest.v1+json"
OCI_CONFIG_MEDIA_TYPE = "application/vnd.oci.image.config.v1+json"
OCI_LAYER_MEDIA_TYPE = "application/vnd.oci.image.layer.v1.tar+gzip"

_TAG_COUNT = 3
_TAGS_LIST_BUDGET_S = 120.0
_TAGS_LIST_INTERVAL_S = 3.0
_DESCRIBE_BUDGET_S = 60.0
_DESCRIBE_INTERVAL_S = 2.0


# NOTE: every byte pushed here is synthetic and meaningless. An ECR Public repository is
# world-visible on gallery.ecr.aws for as long as it exists, so nothing real may be pushed.


def _poll_until(probe, predicate, *, timeout_s, interval_s, description):
    """Bounded retry that RAISES on exhaustion -- never returns its last value."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(
        f"{description} was not observed within {timeout_s}s; last read was {last!r}"
    )


def _ecr_public(ctx):
    """ECR Public's control plane is served ONLY from us-east-1 -- elsewhere every operation
    answers `UnsupportedCommandException: <Op> command is only supported in us-east-1.` The region
    literal is legitimate for exactly that reason, pinned
    through ctx.client(..., region=) so an emulator run still reaches the emulator's endpoint."""
    return ctx.client("ecr-public", region="us-east-1")


def _create_repository(ctx, ecr, name=None, **kwargs):
    name = name or ctx.unique_name("sim2real-behav-ecrpub-disc-")
    resp = ecr.create_repository(repositoryName=name, **kwargs)
    ctx.on_cleanup(lambda: ecr.delete_repository(repositoryName=name, force=True))
    return name, resp


def _primary_alias(registry) -> str:
    primary = [a for a in registry["aliases"] if a.get("primaryRegistryAlias")]
    assert len(primary) == 1, (
        f"expected exactly one primaryRegistryAlias, got {registry['aliases']!r}"
    )
    return primary[0]["name"]


def _registry_base(ctx, registry) -> str:
    """The base URL serving the OCI Distribution v2 protocol: the host in the registry's own
    registryUri, on the target."""
    return ctx.endpoint_url(registry["registryUri"].split("/", 1)[0]).rstrip("/")


def _http(url, headers=None, method="GET"):
    """A bare request returning (status, headers, body). No AWS credentials are ever attached:
    the surface under test is the ANONYMOUS, world-readable one."""
    req = urllib.request.Request(url, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


_CHALLENGE_PARAM_RE = re.compile(r'(\w+)="([^"]*)"')


def _token_url(base, scope) -> str:
    """The token URL for ``scope`` at the realm and service the registry's own Bearer challenge on
    ``/v2/`` names."""
    status, headers, _ = _http(f"{base}/v2/")
    challenge = next((v for k, v in headers.items() if k.lower() == "www-authenticate"), "")
    params = dict(_CHALLENGE_PARAM_RE.findall(challenge))
    assert status == 401 and {"realm", "service"} <= params.keys(), (
        f"GET {base}/v2/ must answer the 401 Bearer challenge naming a realm and a service, got "
        f"{status!r} with Www-Authenticate={challenge!r}"
    )
    return f"{params['realm']}?service={params['service']}&scope={scope}"


def _anon_token(base, repo_path) -> str:
    status, _, body = _http(
        _token_url(base, f"repository:{repo_path}:pull")
    )
    assert status == 200, f"the anonymous token exchange answered {status!r} {body[:200]!r}"
    return json.loads(body)["token"]


def _sha256_digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _upload_blob(ecr, repository_name, data: bytes) -> str:
    digest = _sha256_digest(data)
    upload_id = ecr.initiate_layer_upload(repositoryName=repository_name)["uploadId"]
    ecr.upload_layer_part(
        repositoryName=repository_name,
        uploadId=upload_id,
        partFirstByte=0,
        partLastByte=len(data) - 1,
        layerPartBlob=data,
    )
    ecr.complete_layer_upload(
        repositoryName=repository_name, uploadId=upload_id, layerDigests=[digest]
    )
    return digest


def _tags_list(base, repo_path, token):
    """GET /v2/<repo>/tags/list. Returns (status, parsed_body_or_raw)."""
    status, _, body = _http(
        f"{base}/v2/{repo_path}/tags/list",
        {"Authorization": f"Bearer {token}", "Accept": "application/json"},
    )
    if status != 200:
        return status, body
    return status, json.loads(body)


@tags("axis:happy-path", "concern:data-plane", "dp:endpoint", "plane:data", "cap:c1")
def run(ctx) -> None:
    """Anonymous tags/list returns the control plane's tag set, stable over repeated reads; HEAD on
    a tag answers 200 with no body and the stored digest, length and media type, HEAD by digest
    reports the same digest, and a never-pushed tag is 404."""
    ecr = _ecr_public(ctx)
    registry = ecr.describe_registries()["registries"][0]
    alias = _primary_alias(registry)
    name, _ = _create_repository(ctx, ecr)
    repo_path = f"{alias}/{name}"
    base = _registry_base(ctx, registry)

    # One shared layer, three distinct configs -> three distinct manifests, one tag each.
    layer_bytes = b"sim2real-discovery-layer-" + name.encode() + bytes(range(48))
    layer_digest = _upload_blob(ecr, name, layer_bytes)

    pushed = {}
    for i in range(_TAG_COUNT):
        config_bytes = json.dumps(
            {"architecture": "amd64", "os": "linux", "repo": name, "n": i}, separators=(",", ":")
        ).encode()
        config_digest = _upload_blob(ecr, name, config_bytes)
        manifest = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": OCI_MANIFEST_MEDIA_TYPE,
                "config": {
                    "mediaType": OCI_CONFIG_MEDIA_TYPE,
                    "size": len(config_bytes),
                    "digest": config_digest,
                },
                "layers": [
                    {
                        "mediaType": OCI_LAYER_MEDIA_TYPE,
                        "size": len(layer_bytes),
                        "digest": layer_digest,
                    }
                ],
            },
            separators=(",", ":"),
        )
        tag = f"disc-{i}"
        digest = _sha256_digest(manifest.encode())
        stored = ecr.put_image(
            repositoryName=name,
            imageManifest=manifest,
            imageManifestMediaType=OCI_MANIFEST_MEDIA_TYPE,
            imageTag=tag,
        )["image"]
        assert stored["imageId"]["imageDigest"] == digest, (
            f"PutImage computed {stored['imageId']['imageDigest']!r} for a manifest whose sha256 "
            f"is {digest!r}"
        )
        pushed[tag] = {"manifest": manifest, "digest": digest}

    expected_tags = set(pushed)

    # --- the control plane's answer, established first ------------------------------------------
    control_tags = _poll_until(
        lambda: {
            t["imageTag"]
            for t in ecr.describe_image_tags(repositoryName=name)["imageTagDetails"]
        },
        lambda got: got == expected_tags,
        timeout_s=_DESCRIBE_BUDGET_S,
        interval_s=_DESCRIBE_INTERVAL_S,
        description=f"DescribeImageTags listing exactly {sorted(expected_tags)}",
    )

    # --- the registry's own tag listing, anonymously ------------------------------
    token = _anon_token(base, repo_path)
    listed = _poll_until(
        lambda: _tags_list(base, repo_path, token),
        lambda pair: pair[0] == 200 and set(pair[1].get("tags") or []) == expected_tags,
        timeout_s=_TAGS_LIST_BUDGET_S,
        interval_s=_TAGS_LIST_INTERVAL_S,
        description=(
            f"GET /v2/{repo_path}/tags/list answering 200 with exactly {sorted(expected_tags)}"
        ),
    )[1]
    assert listed.get("name") == repo_path, (
        f"tags/list reported name {listed.get('name')!r}, expected the alias-scoped path "
        f"{repo_path!r}"
    )
    assert set(listed["tags"]) == control_tags, (
        f"the registry lists tags {sorted(listed['tags'])} while DescribeImageTags lists "
        f"{sorted(control_tags)}; one store must not have two answers"
    )
    assert len(listed["tags"]) == len(set(listed["tags"])), (
        f"tags/list repeated a tag: {listed['tags']!r}"
    )

    # --- a freeze detector. Three identical reads, one answer. ------------------------------
    repeats = []
    for _ in range(3):
        status, body = _tags_list(base, repo_path, token)
        assert status == 200, f"a repeated tags/list read answered {status!r} {body!r}"
        repeats.append(tuple(sorted(body["tags"])))
    assert len(set(repeats)) == 1, (
        f"three identical tags/list reads returned three different answers {repeats} -- a read "
        f"changed the listing"
    )
    assert set(repeats[0]) == expected_tags, (
        f"the repeated reads settled on {sorted(repeats[0])}, expected {sorted(expected_tags)}"
    )

    # --- HEAD /manifests/<tag> carries GET's headers and no body ---------------------------
    head_headers = {"Authorization": f"Bearer {token}", "Accept": OCI_MANIFEST_MEDIA_TYPE}
    for tag, info in sorted(pushed.items()):
        manifest_bytes = info["manifest"].encode()
        status, headers, body = _http(
            f"{base}/v2/{repo_path}/manifests/{tag}", head_headers, method="HEAD"
        )
        assert status == 200, (
            f"HEAD /v2/{repo_path}/manifests/{tag} answered {status!r} {body[:200]!r}"
        )
        assert body == b"", (
            f"HEAD returned a {len(body)}-byte body for {tag!r}; the OCI Distribution v2 spec "
            f"requires HEAD to carry the headers of GET and no body: {body[:200]!r}"
        )
        assert headers.get("Docker-Content-Digest") == info["digest"], (
            f"HEAD of {tag!r} reported Docker-Content-Digest "
            f"{headers.get('Docker-Content-Digest')!r}, expected the sha256 of the pushed "
            f"manifest {info['digest']!r}"
        )
        assert headers.get("Content-Length") == str(len(manifest_bytes)), (
            f"HEAD of {tag!r} reported Content-Length {headers.get('Content-Length')!r}, "
            f"expected {len(manifest_bytes)!r} -- the byte length of the manifest that was pushed"
        )
        assert headers.get("Content-Type") == OCI_MANIFEST_MEDIA_TYPE, (
            f"HEAD of {tag!r} reported Content-Type {headers.get('Content-Type')!r}, expected "
            f"{OCI_MANIFEST_MEDIA_TYPE!r}"
        )

        # ...and HEAD by DIGEST reports the same digest, so the tag is an alias, not a copy.
        by_digest_status, by_digest_headers, by_digest_body = _http(
            f"{base}/v2/{repo_path}/manifests/{info['digest']}", head_headers, method="HEAD"
        )
        assert by_digest_status == 200, (
            f"HEAD by digest {info['digest']!r} answered {by_digest_status!r} "
            f"{by_digest_body[:200]!r}"
        )
        assert by_digest_headers.get("Docker-Content-Digest") == info["digest"], (
            f"HEAD by digest reported Docker-Content-Digest "
            f"{by_digest_headers.get('Docker-Content-Digest')!r}, expected {info['digest']!r}"
        )

    # --- a tag that was never pushed. The positive HEADs immediately above are the control. --
    absent_tag = "disc-never-pushed"
    assert absent_tag not in expected_tags, "the absent tag must not be one that was pushed"
    absent_status, _, absent_body = _http(
        f"{base}/v2/{repo_path}/manifests/{absent_tag}", head_headers, method="HEAD"
    )
    assert absent_status == 404, (
        f"HEAD of the never-pushed tag {absent_tag!r} answered {absent_status!r} "
        f"{absent_body[:200]!r}; only {sorted(expected_tags)} exist"
    )
    # ...and the control plane agrees it was never there.
    assert absent_tag not in control_tags, (
        f"DescribeImageTags lists the never-pushed tag {absent_tag!r}: {sorted(control_tags)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
