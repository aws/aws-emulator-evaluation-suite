"""ecsnrt-fargate-task-on-unpushed-tag-fails-pull-until-retagged."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
import time

from behavioral_harness import tags

CHECK = "ecsnrt-fargate-task-on-unpushed-tag-fails-pull-until-retagged"
GROUP = "image-pull"
SERVICES = ["ecs", "ecr", "ec2"]

PUSHED = "dev_build_service_main"
REFERENCED = "dev_build_service_latest"
_STOP_DEADLINE_S = 600

#: The managed execution policy that grants the ECR pull (and log) actions.
EXEC_POLICY = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Fargate task on a never-pushed tag stops with no container imageDigest, while a control on
    the pushed tag records the pushed digest; retagging the manifest under the referenced tag makes
    the same task definition resolve that digest.
    """
    ecs, iam = ctx.client("ecs"), ctx.client("iam")
    repo = _repo(ctx)
    blobs = _image_blobs()
    digest = _push(ctx, repo["repositoryName"], blobs, PUSHED)
    assert digest == blobs["digest"], f"PutImage assigned {digest!r}, expected {blobs['digest']!r}"

    net = _network(ctx, public=True)
    role = ctx.unique_name("sim2real-ecsnrt-exec-")
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
                       "Action": "sts:AssumeRole"}]}), Tags=[{"Key": "sim2real", "Value": "ecsnrt"}])
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role))
    iam.attach_role_policy(RoleName=role, PolicyArn=EXEC_POLICY)
    ctx.on_cleanup(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=EXEC_POLICY))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    cluster = _cluster(ctx, "sim2real-ecsnrt-cl-")

    def definition(tag: str) -> str:
        return _register(ctx, family=ctx.unique_name("sim2real-ecsnrt-td-"), networkMode="awsvpc",
                         requiresCompatibilities=["FARGATE"], cpu="256", memory="512", executionRoleArn=role_arn,
                         containerDefinitions=[{"name": "app", "image": f"{repo['repositoryUri']}:{tag}",
                                                "essential": True}])["taskDefinitionArn"]

    good_td, bad_td = definition(PUSHED), definition(REFERENCED)
    good, bad = _run(ctx, cluster, good_td, net["subnet"]), _run(ctx, cluster, bad_td, net["subnet"])
    done = _stopped(ctx, cluster, [good, bad])

    # The image has no runnable entrypoint, so even a resolved pull stops at container start: the
    # recorded digest, not the stop code, is what tells the two tasks apart.
    g, b = done[good], done[bad]
    assert g["stopCode"] == "TaskFailedToStart", f"the control stopped with {g.get('stopCode')!r}"
    assert [c.get("imageDigest") for c in g["containers"]] == [digest], (
        f"the control on the pushed tag resolved {[c.get('imageDigest') for c in g['containers']]!r}, expected [{digest!r}]"
    )
    assert b["stopCode"] == "TaskFailedToStart", f"the unpushed-tag task stopped with {b.get('stopCode')!r}"
    assert [c.get("imageDigest") for c in b["containers"]] == [None], (
        f"the unpushed tag resolved to {[c.get('imageDigest') for c in b['containers']]!r}; a missing tag has no digest"
    )
    assert b.get("startedAt") is None, f"the unpushed-tag task reports startedAt {b.get('startedAt')!r}"

    # Repair the ONE broken thing: put the pushed manifest under the referenced tag.
    ecr = ctx.client("ecr")
    manifest = ecr.batch_get_image(repositoryName=repo["repositoryName"],
                                   imageIds=[{"imageTag": PUSHED}])["images"][0]["imageManifest"]
    ecr.put_image(repositoryName=repo["repositoryName"], imageManifest=manifest, imageTag=REFERENCED)
    fixed = _run(ctx, cluster, bad_td, net["subnet"])
    f = _stopped(ctx, cluster, [fixed])[fixed]
    assert [c.get("imageDigest") for c in f["containers"]] == [digest], (
        f"after the retag the same definition resolved {[c.get('imageDigest') for c in f['containers']]!r}, expected [{digest!r}]"
    )


def _run(ctx, cluster: str, td: str, subnet: str) -> str:
    """RunTask on Fargate with a public IP (so the pull can reach the registry). A fresh execution
    role is not yet assumable by ECS for a few seconds; that ONE refusal is retried, bounded."""
    from botocore.exceptions import ClientError

    ecs = ctx.client("ecs")
    deadline = time.monotonic() + 120
    while True:
        try:
            r = ecs.run_task(cluster=cluster, taskDefinition=td, launchType="FARGATE",
                             networkConfiguration={"awsvpcConfiguration": {"subnets": [subnet],
                                                                           "assignPublicIp": "ENABLED"}})
            break
        except ClientError as exc:
            if "unable to assume the role" not in str(exc) or time.monotonic() > deadline:
                raise
        time.sleep(5)
    assert r["failures"] == [] and len(r["tasks"]) == 1, f"RunTask returned failures {r['failures']!r}"
    arn = r["tasks"][0]["taskArn"]
    ctx.on_cleanup(lambda: _stopped(ctx, cluster, [arn], stop=True))
    return arn


def _stopped(ctx, cluster: str, arns: list, *, stop: bool = False) -> dict:
    ecs = ctx.client("ecs")
    if stop:
        for a in arns:
            ecs.stop_task(cluster=cluster, task=a)
    tasks = _poll(lambda: ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"],
                  lambda ts: len(ts) == len(arns) and all(t["lastStatus"] == "STOPPED" for t in ts),
                  timeout_s=_STOP_DEADLINE_S, interval_s=10.0, description=f"tasks {arns!r} STOPPED")
    return {t["taskArn"]: t for t in tasks}


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result, or fail naming the last one."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error_code(fn) -> str:
    """The AWS error code fn() raises; a SUCCESS is itself the finding, so it fails loudly."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


#: Every ECS resource is tagged at create, so a tag search finds any remainder.
_ECS_TAGS = [{"key": "sim2real", "value": "ecsnrt"}]

def _cluster(ctx, prefix: str) -> str:
    ecs = ctx.client("ecs")
    name = ctx.unique_name(prefix)
    ecs.create_cluster(clusterName=name, tags=_ECS_TAGS)
    ctx.on_cleanup(lambda: ecs.delete_cluster(cluster=name))
    return name


def _register(ctx, **kwargs) -> dict:
    """Register a task definition and pair it with deregister + delete."""
    ecs = ctx.client("ecs")
    td = ecs.register_task_definition(**kwargs, tags=_ECS_TAGS)["taskDefinition"]
    arn = td["taskDefinitionArn"]

    def _drop() -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_drop)
    return td


def _drop_service(ctx, cluster: str, service: str) -> None:
    """Scale to zero, force-delete, and wait until ECS reports the service INACTIVE (the cluster
    delete registered before it fails while a service is still DRAINING)."""
    ecs = ctx.client("ecs")
    ecs.delete_service(cluster=cluster, service=service, force=True)
    _poll(lambda: ecs.describe_services(cluster=cluster, services=[service])["services"],
          lambda s: not s or s[0]["status"] == "INACTIVE", timeout_s=300.0, interval_s=5.0,
          description=f"service {service} INACTIVE")


def _ec2_tags(kind: str) -> list[dict]:
    """Tag at create, in the same call: an EC2 resource's only cleanup handle is its tag."""
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": "ecsnrt"}]}]


def _network(ctx, *, public: bool = False) -> dict:
    """A VPC with one subnet (and, if public, an IGW default route), every create paired with its
    delete. The subnet delete waits out task ENIs, which ECS releases asynchronously after a task
    stops."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.91.0.0/16", TagSpecifications=_ec2_tags("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: ec2.delete_vpc(VpcId=vpc))
    igw = None
    if public:
        igw = ec2.create_internet_gateway(
            TagSpecifications=_ec2_tags("internet-gateway"))["InternetGateway"]["InternetGatewayId"]
        ctx.on_cleanup(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw))
        ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
        ctx.on_cleanup(lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc))
    az = ec2.describe_availability_zones(Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"][0]["ZoneName"]
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock="10.91.1.0/24", AvailabilityZone=az,
                            TagSpecifications=_ec2_tags("subnet"))["Subnet"]["SubnetId"]

    def _drop_subnet() -> None:
        _poll(lambda: ec2.describe_network_interfaces(Filters=[{"Name": "subnet-id", "Values": [sub]}])["NetworkInterfaces"],
              lambda enis: enis == [], timeout_s=600.0, interval_s=10.0, description=f"task ENIs released from {sub}")
        ec2.delete_subnet(SubnetId=sub)

    ctx.on_cleanup(_drop_subnet)
    if public:
        rt = ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["RouteTables"][0]["RouteTableId"]
        ec2.create_route(RouteTableId=rt, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    return {"vpc": vpc, "subnet": sub}

def _repo(ctx, **kwargs) -> dict:
    ecr = ctx.client("ecr")
    name = ctx.unique_name("sim2real-ecsnrt-repo-")
    repo = ecr.create_repository(repositoryName=name, tags=[{"Key": "sim2real", "Value": "ecsnrt"}],
                                 **kwargs)["repository"]
    ctx.on_cleanup(lambda: ecr.delete_repository(repositoryName=name, force=True))
    return repo


def _image_blobs(entrypoint: str = "/nonexistent") -> dict:
    """A minimal single-layer image built in memory: the layer (gzipped tar of one file), the image
    config naming the layer's diff id, and the schema-2 manifest tying the two together."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        data = b"hello\n"
        info = tarfile.TarInfo("hello.txt")
        info.size, info.mtime = len(data), 0
        tf.addfile(info, io.BytesIO(data))
    raw = buf.getvalue()
    layer = gzip.compress(raw, mtime=0)
    config = json.dumps({"architecture": "amd64", "os": "linux", "config": {"Entrypoint": [entrypoint]},
                         "rootfs": {"type": "layers", "diff_ids": [_sha(raw)]}}, separators=(",", ":")).encode()
    manifest = json.dumps({
        "schemaVersion": 2, "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json", "size": len(config),
                   "digest": _sha(config)},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", "size": len(layer),
                    "digest": _sha(layer)}],
    }, separators=(",", ":"))
    return {"layer": layer, "config": config, "manifest": manifest, "digest": _sha(manifest.encode())}


def _sha(blob: bytes) -> str:
    return "sha256:" + hashlib.sha256(blob).hexdigest()


def _push(ctx, repo: str, blobs: dict, tag: str) -> str:
    """Upload both blobs through the ECR layer API and put the manifest under `tag`; return the
    digest ECR assigned."""
    ecr = ctx.client("ecr")
    for blob in (blobs["layer"], blobs["config"]):
        uid = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
        ecr.upload_layer_part(repositoryName=repo, uploadId=uid, partFirstByte=0,
                              partLastByte=len(blob) - 1, layerPartBlob=blob)
        done = ecr.complete_layer_upload(repositoryName=repo, uploadId=uid, layerDigests=[_sha(blob)])
        assert done["layerDigest"] == _sha(blob), (
            f"CompleteLayerUpload recorded {done['layerDigest']!r} for a blob whose digest is {_sha(blob)!r}"
        )
    put = ecr.put_image(repositoryName=repo, imageManifest=blobs["manifest"], imageTag=tag)["image"]
    return put["imageId"]["imageDigest"]


def _tags_in(ctx, repo: str) -> list:
    ids = []
    for page in ctx.client("ecr").get_paginator("list_images").paginate(repositoryName=repo):
        ids.extend(page["imageIds"])
    return sorted((i.get("imageTag"), i["imageDigest"]) for i in ids)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
