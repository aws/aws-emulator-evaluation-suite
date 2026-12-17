"""registry-v2-push-denied-with-a-corrupted-authorization-token."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import urllib.error
import urllib.request

from behavioral_harness import tags

CHECK = "registry-v2-push-denied-with-a-corrupted-authorization-token"
GROUP = 'registry-data-plane'
SERVICES = ['ecr-public']

# NOTE: every byte pushed here is synthetic and meaningless. An ECR Public repository is
# world-visible on gallery.ecr.aws for as long as it exists, so nothing real may be pushed.


def _ecr_public(ctx):
    """ECR Public is a us-east-1-ONLY API: other regions answer
    `GetAuthorizationToken command is only supported in us-east-1.` Pinned through
    `ctx.client(..., region=)` so an emulator run still reaches the emulator's shared endpoint."""
    return ctx.client("ecr-public", region="us-east-1")


def _create_repository(ctx, ecr, name=None, **kwargs):
    """CreateRepository, registering a force-delete teardown. Returns (name, response)."""
    name = name or ctx.unique_name("sim2real-behav-ecrpub-repo-")
    resp = ecr.create_repository(repositoryName=name, **kwargs)
    ctx.on_cleanup(lambda: ecr.delete_repository(repositoryName=name, force=True))
    return name, resp


def _primary_alias(registry) -> str:
    primary = [a for a in registry["aliases"] if a.get("primaryRegistryAlias")]
    assert len(primary) == 1, f"expected exactly one primaryRegistryAlias, got {registry['aliases']!r}"
    return primary[0]["name"]


def _registry_base(ctx, registry) -> str:
    """The base URL serving the OCI Distribution v2 protocol: the host in the registry's own
    registryUri, on the target."""
    return ctx.endpoint_url(registry["registryUri"].split("/", 1)[0]).rstrip("/")


def _http(url, headers=None, method="GET", data=None):
    req = urllib.request.Request(url, headers=headers or {}, method=method, data=data)
    try:
        with urllib.request.urlopen(req, timeout=90) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


_CHALLENGE_PARAM_RE = re.compile(r'(\w+)="([^"]*)"')


def _token_url(ctx, base, scope) -> str:
    """The token URL for ``scope`` at the realm and service the registry's own Bearer challenge on
    ``/v2/`` names, reached on the target."""
    status, headers, _ = _http(f"{base}/v2/")
    challenge = next((v for k, v in headers.items() if k.lower() == "www-authenticate"), "")
    params = dict(_CHALLENGE_PARAM_RE.findall(challenge))
    assert status == 401 and {"realm", "service"} <= params.keys(), (
        f"GET {base}/v2/ must answer the 401 Bearer challenge naming a realm and a service, got "
        f"{status!r} with Www-Authenticate={challenge!r}"
    )
    return f"{ctx.endpoint_url(params['realm'])}?service={params['service']}&scope={scope}"


def _bearer_for(ctx, base, repo_path, user, password):
    """Exchange an HTTP-Basic `user:password` pair for a push-scoped bearer token, the way a
    container client's credential helper does. Returns (status, token_or_None)."""
    basic = base64.b64encode(f"{user}:{password}".encode()).decode()
    status, _, body = _http(
        _token_url(ctx, base, f"repository:{repo_path}:pull,push"),
        {"Authorization": f"Basic {basic}"},
    )
    if status != 200:
        return status, None
    return status, json.loads(body)["token"]


def _monolithic_push(ctx, base, repo_path, bearer, blob):
    """POST an upload session then PUT the whole blob with ?digest=, per OCI Distribution v2.
    Returns (post_status, put_status, put_headers, last_body)."""
    digest = "sha256:" + hashlib.sha256(blob).hexdigest()
    post_status, post_headers, post_body = _http(
        f"{base}/v2/{repo_path}/blobs/uploads/",
        {"Authorization": f"Bearer {bearer}", "Content-Length": "0"},
        method="POST",
    )
    if post_status not in (201, 202):
        return post_status, None, {}, post_body
    location = post_headers["Location"]
    if not location.startswith("http"):
        location = base + location
    else:
        location = ctx.endpoint_url(location)
    sep = "&" if "?" in location else "?"
    put_status, put_headers, put_body = _http(
        f"{location}{sep}digest={digest}",
        {"Authorization": f"Bearer {bearer}", "Content-Type": "application/octet-stream"},
        method="PUT",
        data=blob,
    )
    return post_status, put_status, put_headers, put_body


@tags(
    "axis:rejection",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
    "cap:c1",
)
def run(ctx) -> None:
    """A registry v2 push with the token password corrupted by one character is refused 400
    DENIED and the blob stays UNAVAILABLE, a wrong username gets 401 at the token exchange and an
    anonymous bearer 401 DENIED, while the real credential pushes the blob AVAILABLE."""
    ecr = _ecr_public(ctx)
    # CreateRepository first: on an account with no prior ECR Public activity, the registry's
    # default alias does not exist until the account's first public repository is created:
    # DescribeRegistries answers `aliases: []` before this call and a populated
    # primaryRegistryAlias immediately after it.
    name, _ = _create_repository(ctx, ecr, tags=[{"Key": "sim2real", "Value": CHECK}])
    registry = ecr.describe_registries()["registries"][0]
    alias = _primary_alias(registry)
    repo_path = f"{alias}/{name}"
    base = _registry_base(ctx, registry)

    auth = ecr.get_authorization_token()["authorizationData"]
    decoded = base64.b64decode(auth["authorizationToken"]).decode()
    user, _, password = decoded.partition(":")
    assert user == "AWS", (
        f"the authorization token must decode to 'AWS:<password>'; the user part was {user!r}"
    )
    assert password, f"the decoded token carried no password: {decoded[:40]!r}..."

    # --- POSITIVE CONTROL FIRST: the real credential really pushes. This is the barrier. ---------
    good_blob = b"sim2real-registryv2-authorized-" + name.encode() + bytes(range(48))
    good_digest = "sha256:" + hashlib.sha256(good_blob).hexdigest()
    good_status, good_bearer = _bearer_for(ctx, base, repo_path, user, password)
    assert good_status == 200, f"the genuine credential's token exchange answered {good_status!r}"
    post_status, put_status, put_headers, put_body = _monolithic_push(
        ctx, base, repo_path, good_bearer, good_blob
    )
    assert post_status == 202, (
        f"POST /blobs/uploads/ with a genuine token answered {post_status!r} {put_body[:200]!r}"
    )
    assert put_status == 201, (
        f"the authorized blob PUT answered {put_status!r} {put_body[:300]!r}"
    )
    assert put_headers.get("Docker-Content-Digest") == good_digest, (
        f"the registry acknowledged {put_headers.get('Docker-Content-Digest')!r}, "
        f"not {good_digest!r}"
    )
    # The ecr-public JSON API must SEE the blob the registry protocol stored: one store, two doors.
    good_avail = ecr.batch_check_layer_availability(
        repositoryName=name, layerDigests=[good_digest]
    )
    assert not good_avail.get("failures"), (
        f"BatchCheckLayerAvailability failed for a blob it just accepted over registry v2: "
        f"{good_avail!r}"
    )
    good_layer = {lay["layerDigest"]: lay for lay in good_avail["layers"]}[good_digest]
    assert good_layer["layerAvailability"] == "AVAILABLE", (
        f"a blob pushed over the registry protocol is invisible to the JSON API: {good_layer!r}"
    )
    assert good_layer["layerSize"] == len(good_blob), (
        f"layerSize was {good_layer['layerSize']!r}, expected {len(good_blob)!r}"
    )

    # --- break EXACTLY ONE thing: one character of the password --------------------------------
    corrupted = password[:-1] + ("A" if password[-1] != "A" else "B")
    assert corrupted != password and len(corrupted) == len(password), (
        "the corruption must change exactly one character and nothing else"
    )
    bad_blob = b"sim2real-registryv2-must-not-land-" + name.encode() + bytes(range(48))
    bad_digest = "sha256:" + hashlib.sha256(bad_blob).hexdigest()

    exchange_status, bad_bearer = _bearer_for(ctx, base, repo_path, user, corrupted)
    assert exchange_status == 200, (
        f"the corrupted-password exchange answered {exchange_status!r}; real AWS answers 200 here "
        f"because /token/ does not validate the password -- if this ever becomes a refusal the "
        f"check below is asserting the wrong barrier"
    )
    bad_post_status, _, _, bad_post_body = _monolithic_push(
        ctx, base, repo_path, bad_bearer, bad_blob
    )
    assert bad_post_status == 400, (
        f"a corrupted authorization token opened an upload session with {bad_post_status!r} "
        f"{bad_post_body[:300]!r}"
    )
    bad_errors = json.loads(bad_post_body)["errors"]
    assert [e["code"] for e in bad_errors] == ["DENIED"], (
        f"the refusal carried {[e['code'] for e in bad_errors]!r}, expected exactly ['DENIED']"
    )

    # --- the effect is ABSENT: nothing was stored under the rejected push's digest ---------------
    bad_avail = ecr.batch_check_layer_availability(repositoryName=name, layerDigests=[bad_digest])
    bad_layer = {lay["layerDigest"]: lay for lay in bad_avail["layers"]}
    assert bad_layer[bad_digest]["layerAvailability"] == "UNAVAILABLE", (
        f"the denied push stored something: {bad_avail!r}"
    )

    # --- two more refusals, distinguishable from the first ---------------------------------------
    wrong_user_status, _ = _bearer_for(ctx, base, repo_path, "NOTAWS", password)
    assert wrong_user_status == 401, (
        f"a wrong username was accepted at the token exchange with {wrong_user_status!r}"
    )

    anon_status, _, anon_body = _http(
        _token_url(ctx, base, f"repository:{repo_path}:pull")
    )
    assert anon_status == 200, f"the anonymous pull-token exchange answered {anon_status!r}"
    anon_bearer = json.loads(anon_body)["token"]
    anon_post_status, _, _, anon_post_body = _monolithic_push(
        ctx, base, repo_path, anon_bearer, bad_blob
    )
    assert anon_post_status == 401, (
        f"an anonymous PULL-scoped bearer opened a push session with {anon_post_status!r} "
        f"{anon_post_body[:300]!r}"
    )
    assert [e["code"] for e in json.loads(anon_post_body)["errors"]] == ["DENIED"], (
        f"{anon_post_body[:300]!r}"
    )

    # --- and the good blob is still the only thing in the store ---------------------------------
    final = ecr.batch_check_layer_availability(
        repositoryName=name, layerDigests=[good_digest, bad_digest]
    )
    final_by_digest = {lay["layerDigest"]: lay["layerAvailability"] for lay in final["layers"]}
    assert final_by_digest == {good_digest: "AVAILABLE", bad_digest: "UNAVAILABLE"}, (
        f"after three refused pushes the store reads {final_by_digest!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
