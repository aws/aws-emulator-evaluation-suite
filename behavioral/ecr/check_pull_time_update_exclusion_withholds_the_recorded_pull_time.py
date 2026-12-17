"""pull-time-update-exclusion-withholds-the-recorded-pull-time."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

# The excluded principal is an IAM role this check creates and assumes, and every pull goes over
# the /v2/ distribution endpoint as that role. The exclusion list is registry-wide, so cleanup
# deregisters it unconditionally.

DOCKER_V2 = "application/vnd.docker.distribution.manifest.v2+json"
DOCKER_CONFIG = "application/vnd.docker.container.image.v1+json"
DOCKER_LAYER = "application/vnd.docker.image.rootfs.diff.tar.gzip"

LATENCY_BUDGET_S = 90.0
# Three times the largest latency the calibration leg accepts, so every calibrated window fits.
HOLD_CEILING_S = 3.0 * LATENCY_BUDGET_S
# Slack on each side of the live-clock window around the pulls, for skew between this host's clock
# and the registry's.
CLOCK_SKEW_S = 5.0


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


def _create_repo(ecr, ctx, scenario):
    name = ctx.unique_name("sim2real-behav-ecr-pulltime-")
    ecr.create_repository(repositoryName=name, tags=[{"Key": "sim2real", "Value": scenario}])
    ctx.on_cleanup(lambda: _delete_repo_verified(ecr, name))
    return name


def _repo_absent(ecr, name):
    try:
        ecr.describe_repositories(repositoryNames=[name])
    except ecr.exceptions.RepositoryNotFoundException:
        return True
    return False


def _delete_repo_verified(ecr, name, timeout_s=40):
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


def _drop_exclusion(ecr, principal_arn):
    if principal_arn not in set(ecr.list_pull_time_update_exclusions()["pullTimeUpdateExclusions"]):
        return
    try:
        ecr.deregister_pull_time_update_exclusion(principalArn=principal_arn)
    except ClientError as exc:
        print(f"LEAK: deregister_pull_time_update_exclusion({principal_arn}) failed with {exc!r}")
        raise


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


_PULL_POLICY = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "ecr:GetAuthorizationToken",
                    "ecr:BatchCheckLayerAvailability",
                    "ecr:BatchGetImage",
                    "ecr:GetDownloadUrlForLayer",
                ],
                "Resource": "*",
            }
        ],
    }
)


def _create_puller_role(ctx):
    """A role this check owns, trusted by its own account and allowed only to pull."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ecr-puller-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    iam.put_role_policy(RoleName=name, PolicyName="pull", PolicyDocument=_PULL_POLICY)
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName="pull"))
    return arn


def _puller_auth(ctx, role_arn, timeout_s=60.0):
    """Basic auth for the registry, minted by the assumed puller role (bounded IAM-propagation
    retry at first use)."""
    sts = ctx.client("sts")
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-ecr-puller")[
                "Credentials"
            ]
            role_ecr = ctx.client(
                "ecr",
                creds={
                    "aws_access_key_id": creds["AccessKeyId"],
                    "aws_secret_access_key": creds["SecretAccessKey"],
                    "aws_session_token": creds["SessionToken"],
                },
            )
            return _basic_auth(role_ecr)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDenied", "AccessDeniedException"):
                raise
            if time.monotonic() >= deadline:
                raise AssertionError(f"the puller role {role_arn} never became usable: {exc}") from exc
            time.sleep(3.0)


def _push_image(ecr, repo, marker):
    """Docker-free push through the AWS layer-upload API; returns (digest, layer_digest)."""
    layer_gz, layer_raw = _gzip_tar([(f"sim2real/{marker}.txt", f"pull-time {marker}\n".encode())])
    config = json.dumps(
        {
            "architecture": "amd64",
            "os": "linux",
            "config": {},
            "history": [{"created_by": f"sim2real {marker}"}],
            "rootfs": {"type": "layers", "diff_ids": [_sha256_digest(layer_raw)]},
        },
        sort_keys=True,
    ).encode()
    blobs = {}
    for blob in (layer_gz, config):
        digest = _sha256_digest(blob)
        upload_id = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
        ecr.upload_layer_part(
            repositoryName=repo,
            uploadId=upload_id,
            partFirstByte=0,
            partLastByte=len(blob) - 1,
            layerPartBlob=blob,
        )
        done = ecr.complete_layer_upload(
            repositoryName=repo, uploadId=upload_id, layerDigests=[digest]
        )
        assert done["layerDigest"] == digest, (
            f"CompleteLayerUpload committed {done.get('layerDigest')!r} for bytes hashing to "
            f"{digest!r}"
        )
        blobs[digest] = len(blob)
    manifest = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": DOCKER_V2,
            "config": {
                "mediaType": DOCKER_CONFIG,
                "size": len(config),
                "digest": _sha256_digest(config),
            },
            "layers": [
                {
                    "mediaType": DOCKER_LAYER,
                    "size": len(layer_gz),
                    "digest": _sha256_digest(layer_gz),
                }
            ],
        },
        sort_keys=True,
    )
    put = ecr.put_image(
        repositoryName=repo,
        imageManifest=manifest,
        imageManifestMediaType=DOCKER_V2,
        imageTag=marker,
    )
    digest = put["image"]["imageId"]["imageDigest"]
    assert digest == _sha256_digest(manifest.encode()), (
        f"PutImage minted {digest!r} for manifest bytes hashing to "
        f"{_sha256_digest(manifest.encode())!r}"
    )
    return digest, _sha256_digest(layer_gz)


def _real_pull(ctx, registry, repo, tag, layer_digest, auth):
    """A real pull over the distribution protocol: resolve the tag, fetch the manifest, then fetch
    the layer blob through the 307 to the presigned URL. Asserts each hop, so a pull that did not
    actually transfer bytes cannot be mistaken for one that did."""
    base = f"{registry}/v2/{repo}"
    h_status, h_headers, _h_body = _http("HEAD", f"{base}/manifests/{tag}",
                                        {**auth, "Accept": DOCKER_V2})
    assert h_status == 200, f"HEAD on {tag!r} during the pull returned {h_status!r}"
    m_status, _m_headers, manifest = _http("GET", f"{base}/manifests/{tag}",
                                          {**auth, "Accept": DOCKER_V2})
    assert m_status == 200, f"manifest GET during the pull returned {m_status!r}"
    assert _sha256_digest(manifest) == h_headers.get("docker-content-digest"), (
        f"the manifest served during the pull hashes to {_sha256_digest(manifest)!r} but HEAD "
        f"reported {h_headers.get('docker-content-digest')!r}"
    )
    b_status, b_headers, b_body = _http("GET", f"{base}/blobs/{layer_digest}", auth)
    assert b_status == 307, (
        f"the blob GET during the pull returned {b_status!r}, expected a 307 to a presigned URL: "
        f"{b_body[:200]!r}"
    )
    location = b_headers.get("location")
    assert location, f"the 307 carried no Location header: {b_headers!r}"
    d_status, _d_headers, blob = _http("GET", ctx.endpoint_url(location))
    assert d_status == 200, f"the presigned blob URL returned {d_status!r}: {blob[:200]!r}"
    assert _sha256_digest(blob) == layer_digest, (
        f"the pulled layer hashes to {_sha256_digest(blob)!r}, expected {layer_digest!r}; no real "
        f"bytes were transferred so this was not a pull"
    )


def _recorded_pull_time(ecr, repo, digest):
    """lastRecordedPullTime for one image, or None when the member is absent."""
    detail = ecr.describe_images(
        repositoryName=repo, imageIds=[{"imageDigest": digest}]
    )["imageDetails"][0]
    return detail.get("lastRecordedPullTime")


CHECK = "pull-time-update-exclusion-withholds-the-recorded-pull-time"
GROUP = "data-plane"
SERVICES = ["ecr"]


@tags("axis:negative-delivery", "cap:c1", "cap:c4", "concern:data-plane", "dp:endpoint",
      "plane:data", "resource:account-singleton:ecr-pull-time-exclusions")
def run(ctx) -> None:
    """RegisterPullTimeUpdateExclusion withholds the recorded pull time: an excluded principal's pull
    leaves lastRecordedPullTime absent for three times the latency an unexcluded pull took to record,
    and after DeregisterPullTimeUpdateExclusion a pull records a time bounded by the live clock."""
    ecr = ctx.client("ecr")
    registry = _registry_host(ctx)
    principal_arn = _create_puller_role(ctx)
    auth = _puller_auth(ctx, principal_arn)

    # ---- Leg 1: calibrate. An unexcluded pull, and how long ECR takes to record it. ----
    calib_repo = _create_repo(ecr, ctx, "pull-time-calibration")
    calib_digest, calib_layer = _push_image(ecr, calib_repo, "calib")
    baseline = _recorded_pull_time(ecr, calib_repo, calib_digest)
    assert baseline is None, (
        f"a freshly pushed image in {calib_repo!r} already reports lastRecordedPullTime "
        f"{baseline!r}; a push is not a pull, and with a non-empty baseline nothing below can be "
        f"evidence"
    )
    listed_before = set(ecr.list_pull_time_update_exclusions()["pullTimeUpdateExclusions"])
    assert principal_arn not in listed_before, (
        f"{principal_arn!r} is already on the registry's exclusion list before this check "
        f"registered it; the calibration pull would be suppressed and L unmeasurable. Current "
        f"list: {sorted(listed_before)}"
    )

    _real_pull(ctx, registry, calib_repo, "calib", calib_layer, auth)
    calib_started = time.monotonic()
    deadline = calib_started + LATENCY_BUDGET_S
    calib_recorded = None
    while time.monotonic() < deadline:
        calib_recorded = _recorded_pull_time(ecr, calib_repo, calib_digest)
        if calib_recorded is not None:
            break
        time.sleep(3.0)
    assert calib_recorded is not None, (
        f"an UNEXCLUDED pull of {calib_repo}:calib never produced a lastRecordedPullTime within "
        f"{LATENCY_BUDGET_S}s. Without a positive latency there is no calibrated window, so the "
        f"suppression legs below cannot distinguish 'the exclusion worked' from 'ECR records pull "
        f"times slowly'"
    )
    latency_s = time.monotonic() - calib_started
    hold_s = min(3.0 * max(latency_s, 1.0), HOLD_CEILING_S)

    # ---- Leg 2: the exclusion. A real pull by the excluded principal records nothing. ----
    ecr.register_pull_time_update_exclusion(principalArn=principal_arn)
    ctx.on_cleanup(lambda: _drop_exclusion(ecr, principal_arn))
    # pullTimeUpdateExclusions is a list of ARN strings, not of structures.
    registered = set(ecr.list_pull_time_update_exclusions()["pullTimeUpdateExclusions"])
    assert principal_arn in registered, (
        f"after RegisterPullTimeUpdateExclusion({principal_arn!r}) the registry's exclusion list is "
        f"{sorted(registered)}; the puller role is not on it, so nothing below would be a "
        f"suppression test"
    )

    excluded_repo = _create_repo(ecr, ctx, "pull-time-excluded")
    excluded_digest, excluded_layer = _push_image(ecr, excluded_repo, "excluded")
    excluded_pull_started = datetime.now(timezone.utc)
    _real_pull(ctx, registry, excluded_repo, "excluded", excluded_layer, auth)

    window_started = time.monotonic()
    observations = 0
    while True:
        suppressed = _recorded_pull_time(ecr, excluded_repo, excluded_digest)
        assert suppressed is None, (
            f"{excluded_repo}:excluded reports lastRecordedPullTime {suppressed!r} after a pull by "
            f"{principal_arn!r}, which is on the registry's pull-time-update exclusion list. The "
            f"API contract is that ECR will not record the pull time for an excluded principal"
        )
        observations += 1
        if time.monotonic() - window_started >= hold_s:
            break
        time.sleep(5.0)
    held_s = time.monotonic() - window_started
    assert observations >= 3, (
        f"only {observations} observation(s) of the suppressed field over {held_s:.1f}s; the "
        f"absence must be a held state, not a single sample"
    )
    # The calibration image's record is still reported through the same operation, so DescribeImages
    # can report the field. Its reads are eventually consistent, so a read may omit it for a while.
    calib_deadline = time.monotonic() + LATENCY_BUDGET_S
    while _recorded_pull_time(ecr, calib_repo, calib_digest) is None:
        assert time.monotonic() < calib_deadline, (
            f"{calib_repo}:calib reported no lastRecordedPullTime for {LATENCY_BUDGET_S}s after the "
            f"hold window; the field is not reported, so its absence on the excluded image proves nothing"
        )
        time.sleep(2.0)

    # ---- Leg 3: restore. Deregister, pull the SAME image again, and demand the record. ----
    ecr.deregister_pull_time_update_exclusion(principalArn=principal_arn)
    still_listed = set(ecr.list_pull_time_update_exclusions()["pullTimeUpdateExclusions"])
    assert principal_arn not in still_listed, (
        f"{principal_arn!r} is still on the exclusion list immediately after "
        f"DeregisterPullTimeUpdateExclusion: {sorted(still_listed)}"
    )

    # The deregistration can take a moment to reach the pull path, so the identical pull repeats
    # every 15 s until one is recorded.
    _real_pull(ctx, registry, excluded_repo, "excluded", excluded_layer, auth)
    restore_started = last_pull = time.monotonic()
    deadline = restore_started + max(3.0 * latency_s, LATENCY_BUDGET_S)
    restored = None
    while time.monotonic() < deadline:
        restored = _recorded_pull_time(ecr, excluded_repo, excluded_digest)
        if restored is not None:
            break
        if time.monotonic() - last_pull >= 15.0:
            _real_pull(ctx, registry, excluded_repo, "excluded", excluded_layer, auth)
            last_pull = time.monotonic()
        time.sleep(3.0)
    after_pull = datetime.now(timezone.utc)
    assert restored is not None, (
        f"{excluded_repo}:excluded still reports no lastRecordedPullTime {time.monotonic() - restore_started:.1f}s "
        f"after the exclusion was removed and the identical pull was repeated. Without this leg the "
        f"suppression above is indistinguishable from 'this target never records pull times'"
    )
    # Ordering on the service's own clock: the restored record is later than the calibration
    # pull's record, which happened before the excluded pull, so it describes a pull of this run.
    assert restored > calib_recorded, (
        f"lastRecordedPullTime {restored.isoformat()} on {excluded_repo}:excluded is not later than "
        f"the calibration pull's {calib_recorded.isoformat()}, which ran before it"
    )
    # Two-sided against the LIVE clock, which no recording can carry, with a few seconds of slack
    # for clock skew: the value is the time of the excluded pull or of the restore pull, never of a
    # pull before this run's excluded one and never later than the restore pull's end.
    skew = timedelta(seconds=CLOCK_SKEW_S)
    assert excluded_pull_started - skew <= restored <= after_pull + skew, (
        f"lastRecordedPullTime is {restored.isoformat()}, outside the window of this run's excluded "
        f"and restore pulls ({excluded_pull_started.isoformat()} .. {after_pull.isoformat()}, "
        f"+/- {CLOCK_SKEW_S}s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
