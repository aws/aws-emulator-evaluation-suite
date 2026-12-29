"""container-group-definition-game-server-describe-returns-create-members."""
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

CHECK = "container-group-definition-game-server-describe-returns-create-members"
GROUP = "state"
SERVICES = ["gamelift"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _layer() -> tuple[bytes, str]:
    """A gzipped tar holding one text file, and the sha256 of the uncompressed tar."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        data = b"game server placeholder content\n"
        info = tarfile.TarInfo("srv/notes.txt")
        info.size, info.mtime, info.mode = len(data), 0, 0o644
        tar.addfile(info, io.BytesIO(data))
    plain = raw.getvalue()
    packed = gzip.compress(plain, mtime=0)
    return packed, "sha256:" + hashlib.sha256(plain).hexdigest()


def _push_blob(ecr, repo: str, blob: bytes) -> str:
    digest = "sha256:" + hashlib.sha256(blob).hexdigest()
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(
        repositoryName=repo, uploadId=upload, partFirstByte=0,
        partLastByte=len(blob) - 1, layerPartBlob=blob,
    )
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[digest])
    return digest


def _push_image(ecr, repo: str, image_tag: str) -> None:
    """Push a one-layer linux/amd64 image whose only content the check wrote."""
    layer, diff_id = _layer()
    config = json.dumps({
        "architecture": "amd64", "os": "linux",
        "config": {"Cmd": ["/srv/notes.txt"]},
        "rootfs": {"type": "layers", "diff_ids": [diff_id]},
    }, separators=(",", ":")).encode()
    layer_digest = _push_blob(ecr, repo, layer)
    config_digest = _push_blob(ecr, repo, config)
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json",
                   "size": len(config), "digest": config_digest},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    "size": len(layer), "digest": layer_digest}],
    }
    ecr.put_image(repositoryName=repo, imageManifest=json.dumps(manifest), imageTag=image_tag)


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    budget = cap if left is None else max(5.0, min(cap, left - 60.0))
    return time.monotonic() + budget


def _until_settled(ctx, gl, name: str) -> dict:
    """Poll until the definition leaves COPYING; raise if it never does."""
    end = _deadline(ctx, 600.0)
    while True:
        cgd = gl.describe_container_group_definition(Name=name)["ContainerGroupDefinition"]
        if cgd["Status"] != "COPYING":
            return cgd
        if time.monotonic() > end:
            raise AssertionError(f"definition still COPYING at the deadline: {cgd!r}")
        time.sleep(2)


def _delete_definition(ctx, gl, name: str) -> None:
    """Delete every version, then wait until the definition reads as not found."""
    try:
        gl.delete_container_group_definition(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    end = _deadline(ctx, 120.0)
    while True:
        try:
            gl.describe_container_group_definition(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"container group definition {name} still readable after delete")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A GAME_SERVER container group definition settles READY and DescribeContainerGroupDefinition
    returns each member the create set: ports, SDK version, environment, dependencies, limits.

    Reference: https://docs.aws.amazon.com/gameliftservers/latest/apireference/API_CreateContainerGroupDefinition.html
    """
    gl = ctx.client("gamelift")
    ecr = ctx.client("ecr")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    repo = ctx.unique_name("sim2real-cgdimg-").lower()
    name = ctx.unique_name("sim2real-cgdgs-")

    created_repo = ecr.create_repository(repositoryName=repo, tags=tag)["repository"]
    ctx.on_cleanup(
        _teardown(lambda r=repo: ecr.delete_repository(repositoryName=r, force=True),
                  "RepositoryNotFoundException")
    )
    repo_uri = created_repo["repositoryUri"]
    assert repo_uri.endswith(f"/{repo}"), f"repository URI does not end in the repository name: {repo_uri!r}"
    _push_image(ecr, repo, "v1")
    image = f"{repo_uri}:v1"

    game = {
        "ContainerName": "game",
        "ImageUri": image,
        "PortConfiguration": {"ContainerPortRanges": [
            {"FromPort": 7770, "ToPort": 7779, "Protocol": "UDP"},
            {"FromPort": 8080, "ToPort": 8080, "Protocol": "TCP"},
        ]},
        "ServerSdkVersion": "5.2.0",
        "EnvironmentOverride": [{"Name": "MATCH_MODE", "Value": "ranked"}],
        "DependsOn": [{"ContainerName": "helper", "Condition": "START"}],
    }
    helper = {
        "ContainerName": "helper",
        "ImageUri": image,
        "Essential": False,
        "MemoryHardLimitMebibytes": 128,
        "Vcpu": 0.25,
        "EnvironmentOverride": [{"Name": "ROLE", "Value": "sidecar"}],
    }
    created = gl.create_container_group_definition(
        Name=name,
        ContainerGroupType="GAME_SERVER",
        OperatingSystem="AMAZON_LINUX_2023",
        TotalMemoryLimitMebibytes=1024,
        TotalVcpuLimit=1.0,
        GameServerContainerDefinition=game,
        SupportContainerDefinitions=[helper],
        VersionDescription="first cut",
        Tags=tag,
    )["ContainerGroupDefinition"]
    ctx.on_cleanup(lambda n=name: _delete_definition(ctx, gl, n))
    arn = created["ContainerGroupDefinitionArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:gamelift:{re.escape(ctx.region)}:{ctx.account}:containergroupdefinition/{re.escape(name)}:1",
        arn,
    ), f"definition ARN has an unexpected form: {arn!r}"

    got = _until_settled(ctx, gl, name)
    assert got["Status"] == "READY", (
        f"definition settled {got['Status']!r} with reason {got.get('StatusReason')!r}"
    )
    top = {k: got.get(k) for k in (
        "Name", "ContainerGroupType", "OperatingSystem", "TotalMemoryLimitMebibytes",
        "TotalVcpuLimit", "VersionDescription", "VersionNumber", "ContainerGroupDefinitionArn",
    )}
    assert top == {
        "Name": name, "ContainerGroupType": "GAME_SERVER", "OperatingSystem": "AMAZON_LINUX_2023",
        "TotalMemoryLimitMebibytes": 1024, "TotalVcpuLimit": 1.0, "VersionDescription": "first cut",
        "VersionNumber": 1, "ContainerGroupDefinitionArn": arn,
    }, f"describe returned top-level members {top!r}"

    read_game = got["GameServerContainerDefinition"]
    for member, value in game.items():
        assert read_game.get(member) == value, (
            f"game server container {member}={read_game.get(member)!r}, the create sent {value!r}"
        )
    digest = read_game.get("ResolvedImageDigest", "")
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", digest), f"resolved image digest is {digest!r}"

    support = got["SupportContainerDefinitions"]
    assert [c["ContainerName"] for c in support] == ["helper"], (
        f"support containers read back as {[c.get('ContainerName') for c in support]!r}"
    )
    for member, value in helper.items():
        assert support[0].get(member) == value, (
            f"support container {member}={support[0].get(member)!r}, the create sent {value!r}"
        )
    assert support[0].get("ResolvedImageDigest") == digest, (
        f"the two containers share one image but resolved {support[0].get('ResolvedImageDigest')!r} "
        f"and {digest!r}"
    )

    pinned = gl.describe_container_group_definition(Name=arn, VersionNumber=1)["ContainerGroupDefinition"]
    assert pinned == got, f"describe by versioned ARN differs from describe by name: {pinned!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
