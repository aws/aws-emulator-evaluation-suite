"""association-container-log-type-mismatch-rejected."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "association-container-log-type-mismatch-rejected"
GROUP = "validation"
SERVICES = ["cleanroomsml"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _associations_named(crml, membership_id: str, names: set[str]) -> dict[str, str]:
    """``{name: arn}`` of the membership's associations whose name is in ``names``."""
    found: dict[str, str] = {}
    pages = crml.get_paginator("list_configured_model_algorithm_associations").paginate(
        membershipIdentifier=membership_id
    )
    for page in pages:
        for item in page["configuredModelAlgorithmAssociations"]:
            if item["name"] in names:
                found[item["name"]] = item["configuredModelAlgorithmAssociationArn"]
    return found


def _drop_named(crml, membership_id: str, name: str) -> None:
    """Delete an association called ``name`` if a refused create made one after all."""
    for arn in _associations_named(crml, membership_id, {name}).values():
        crml.delete_configured_model_algorithm_association(
            membershipIdentifier=membership_id, configuredModelAlgorithmAssociationArn=arn,
        )


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _blob(ecr, repo: str, data: bytes) -> str:
    """Upload ``data`` as one content-addressed blob of ``repo``; returns its digest."""
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(
        repositoryName=repo, uploadId=upload, partFirstByte=0,
        partLastByte=len(data) - 1, layerPartBlob=data,
    )
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[digest])
    return digest


def _push_training_image(ecr, repo: str, tag: str) -> None:
    """Push a one-layer image holding only a script this check writes."""
    script = b"print('training entry point')\n"
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tar:
        info = tarfile.TarInfo("train.py")
        info.size, info.mtime = len(script), 0
        tar.addfile(info, io.BytesIO(script))
    layer_tar = tar_buf.getvalue()
    layer = gzip.compress(layer_tar, mtime=0)
    config = json.dumps({
        "architecture": "amd64",
        "os": "linux",
        "config": {"Entrypoint": ["python3", "/train.py"]},
        "rootfs": {"type": "layers",
                   "diff_ids": ["sha256:" + hashlib.sha256(layer_tar).hexdigest()]},
    }).encode()
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json",
                   "size": len(config), "digest": _blob(ecr, repo, config)},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    "size": len(layer), "digest": _blob(ecr, repo, layer)}],
    }
    ecr.put_image(
        repositoryName=repo, imageManifest=json.dumps(manifest), imageTag=tag,
        imageManifestMediaType=manifest["mediaType"],
    )


def _create_with_role_retry(ctx, crml, **kwargs) -> str:
    # A new role is refused until IAM has propagated it to the service.
    attempts, delay = 0, 2.0
    deadline = time.monotonic() + _cap(ctx, 120.0)
    while True:
        attempts += 1
        try:
            return crml.create_configured_model_algorithm(**kwargs)["configuredModelAlgorithmArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            if attempts >= 10 or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An association's container log policy refuses a filter pattern on ERROR_SUMMARY logs and a
    redaction configuration on ALL logs with ValidationException; the valid pairings are kept.
    """
    iam = ctx.client("iam")
    ecr = ctx.client("ecr")
    cr = ctx.client("cleanrooms")
    crml = ctx.client("cleanroomsml")

    repo_name = ctx.unique_name("sim2real-behav-crml-logs-").lower()
    repo = ecr.create_repository(
        repositoryName=repo_name, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["repository"]
    ctx.on_cleanup(_teardown(
        lambda n=repo_name: ecr.delete_repository(repositoryName=n, force=True),
        "RepositoryNotFoundException",
    ))
    _push_training_image(ecr, repo_name, "v1")

    role_name = ctx.unique_name("sim2real-behav-crml-logs-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "cleanrooms-ml.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    pull = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
                "Resource": repo["repositoryArn"],
            },
            {"Effect": "Allow", "Action": "ecr:GetAuthorizationToken", "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="image-pull", PolicyDocument=json.dumps(pull))
    ctx.on_cleanup(_teardown(
        lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName="image-pull"),
        "NoSuchEntity",
    ))

    algo_arns = []
    for _ in range(2):  # an algorithm is associated with a collaboration at most once
        arn = _create_with_role_retry(
            ctx,
            crml,
            name=ctx.unique_name("sim2real-behav-crml-logs-"),
            roleArn=role_arn,
            trainingContainerConfig={"imageUri": f"{repo['repositoryUri']}:v1"},
            tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(_teardown(
            lambda a=arn: crml.delete_configured_model_algorithm(configuredModelAlgorithmArn=a),
            "ResourceNotFoundException",
        ))
        algo_arns.append(arn)

    collab_id = cr.create_collaboration(
        name=ctx.unique_name("sim2real-behav-crml-logs-"),
        description="single-member collaboration",
        members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="owner",
        queryLogStatus="DISABLED",
        tags={"sim2real": CHECK},
    )["collaboration"]["id"]
    ctx.on_cleanup(_teardown(
        lambda c=collab_id: cr.delete_collaboration(collaborationIdentifier=c),
        "ResourceNotFoundException",
    ))
    # The creator's membership goes with the collaboration's delete.
    membership_id = cr.create_membership(
        collaborationIdentifier=collab_id, queryLogStatus="DISABLED", tags={"sim2real": CHECK},
    )["membership"]["id"]

    def logs_policy(entry: dict) -> dict:
        return {"policies": {"trainedModels": {"containerLogs": [
            {"allowedAccountIds": [ctx.account], **entry}
        ]}}}

    def associate(name: str, entry: dict, algo_arn: str):
        return crml.create_configured_model_algorithm_association(
            membershipIdentifier=membership_id,
            configuredModelAlgorithmArn=algo_arn,
            name=name,
            privacyConfiguration=logs_policy(entry),
            tags={"sim2real": CHECK},
        )

    redact = {"logRedactionConfiguration": {"entitiesToRedact": ["ALL_PERSONALLY_IDENTIFIABLE_INFORMATION"]}}
    summary_ok = {"logType": "ERROR_SUMMARY", **redact}
    all_ok = {"logType": "ALL", "filterPattern": "Traceback"}
    summary_filtered = {"logType": "ERROR_SUMMARY", "filterPattern": "Traceback"}
    all_redacted = {"logType": "ALL", **redact}

    refused_names = {}
    for label, entry, message in (
        ("filtered", summary_filtered,
         "You provided a filter pattern for an ERROR_SUMMARY log type. Provide a filter pattern "
         "with a log type:ALL or provide a log type:ERROR_SUMMARY without a filter pattern and "
         "try again."),
        ("redacted", all_redacted,
         "You provided a log redaction configuration with a log type: ALL. Provide a log "
         "redaction configuration with log type: ERROR_SUMMARY and try again."),
    ):
        name = ctx.unique_name(f"sim2real-behav-crml-logs-{label}-")
        ctx.on_cleanup(lambda n=name: _drop_named(crml, membership_id, n))
        got = _refusal(lambda n=name, e=entry: associate(n, e, algo_arns[0]))
        assert got == ("ValidationException", message), (
            f"the {label} log policy {entry!r} answered {got!r}"
        )
        refused_names[name] = entry

    kept = {}
    for label, entry, algo_arn in (("summary", summary_ok, algo_arns[0]),
                                   ("all", all_ok, algo_arns[1])):
        name = ctx.unique_name(f"sim2real-behav-crml-logs-{label}-")
        arn = associate(name, entry, algo_arn)["configuredModelAlgorithmAssociationArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: crml.delete_configured_model_algorithm_association(
                membershipIdentifier=membership_id, configuredModelAlgorithmAssociationArn=a,
            ),
            "ResourceNotFoundException",
        ))
        kept[name] = (arn, entry)

    everything = set(kept) | set(refused_names)
    deadline = time.monotonic() + _cap(ctx, 60.0)
    while not set(kept) <= set(listed := _associations_named(crml, membership_id, everything)):
        assert time.monotonic() < deadline, f"the accepted associations never listed: {listed!r}"
        time.sleep(2)
    assert not set(refused_names) & set(listed), (
        f"a refused association was stored anyway: {sorted(set(refused_names) & set(listed))!r}"
    )

    for name, (arn, entry) in kept.items():
        got = crml.get_configured_model_algorithm_association(
            membershipIdentifier=membership_id, configuredModelAlgorithmAssociationArn=arn,
        )["privacyConfiguration"]["policies"]["trainedModels"]["containerLogs"]
        want = logs_policy(entry)["policies"]["trainedModels"]["containerLogs"]
        assert got == want, f"association {name!r} kept the log policy {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
