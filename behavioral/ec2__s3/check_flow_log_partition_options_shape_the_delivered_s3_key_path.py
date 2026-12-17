"""flow-log-partition-options-shape-the-delivered-s3-key-path."""
from __future__ import annotations

import calendar
import gzip
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flow-log-partition-options-shape-the-delivered-s3-key-path"
GROUP = "flow-log-s3-delivery-layout"
SERVICES = ["ec2", "s3"]

INSTANCE_TYPE = "t3.micro"
PROBE_PORT = 27431


# timing:real-time — buffer: 60 s https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs.html
@tags("cap:c2", "plane:data", "dp:api", "concern:data-plane", "concern:representation",
      "axis:happy-path", "timing:real-time")
def run(ctx) -> None:
    """Hourly partitions add an hour folder to the plain S3 layout, its date and hour folders
    matching the file's timestamp; Hive prefixes without hourly partitions end at day=, their date
    folders matching the file's date.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-s3-path.html
    """
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")
    acct, region = ctx.account, ctx.region
    began = int(time.time())

    bucket = ctx.unique_name("sim2real-flpart-").lower()
    _make_bucket(ctx, s3, bucket)

    subnet_id, client_sg, server_sg = _network(ctx, ec2, "10.73.0.0/16", "10.73.4.0/24")

    layouts = {
        "hourly": {"FileFormat": "plain-text", "HiveCompatiblePartitions": False,
                   "PerHourPartition": True},
        "hivedaily": {"FileFormat": "plain-text", "HiveCompatiblePartitions": True,
                      "PerHourPartition": False},
    }
    flow_ids = {}
    for prefix, opts in layouts.items():
        flow_ids[prefix] = _flow_log(ctx, ec2, subnet_id, f"arn:aws:s3:::{bucket}/{prefix}", opts)

    server_ip = _launch(ctx, ec2, subnet_id, server_sg, _idle_script())
    client_ip = _launch(ctx, ec2, subnet_id, client_sg, _probe_script(server_ip))

    found = _await_records(ctx, s3, bucket, [f"{p}/" for p in layouts], client_ip, server_ip)
    now = int(time.time())

    tail = (re.escape(f"{acct}_vpcflowlogs_{region}_") + r"(?P<fl>fl-[0-9a-f]+)_"
            r"(?P<fy>\d{4})(?P<fm>\d{2})(?P<fd>\d{2})T(?P<fh>\d{2})(?P<fmin>\d{2})Z_[0-9a-f]+\.log\.gz")
    patterns = {
        "hourly": re.compile(
            re.escape(f"hourly/AWSLogs/{acct}/vpcflowlogs/{region}/")
            + r"(?P<y>\d{4})/(?P<m>\d{2})/(?P<d>\d{2})/(?P<h>\d{2})/" + tail + r"\Z"),
        "hivedaily": re.compile(
            re.escape(f"hivedaily/AWSLogs/aws-account-id={acct}/aws-service=vpcflowlogs/"
                      f"aws-region={region}/")
            + r"year=(?P<y>\d{4})/month=(?P<m>\d{2})/day=(?P<d>\d{2})/" + tail + r"\Z"),
    }
    for prefix, keys in found.items():
        name = prefix.rstrip("/")
        assert keys, f"no object under {prefix!r} carried the probe flow"
        for key in keys:
            hit = patterns[name].match(key)
            assert hit, f"{name} flow log delivered {key!r}, which is not {patterns[name].pattern!r}"
            assert hit["fl"] == flow_ids[name], (
                f"{name} object {key!r} names flow log {hit['fl']!r}, created {flow_ids[name]!r}"
            )
            folder = (hit["y"], hit["m"], hit["d"])
            stamp = (hit["fy"], hit["fm"], hit["fd"])
            assert folder == stamp, f"{name} key {key!r}: date folder {folder!r} != file date {stamp!r}"
            if name == "hourly":
                assert hit["h"] == hit["fh"], (
                    f"hourly key {key!r}: hour folder {hit['h']!r} != file hour {hit['fh']!r}"
                )
            stamp_s = calendar.timegm(time.strptime(
                "".join(stamp) + hit["fh"] + hit["fmin"], "%Y%m%d%H%M"))
            assert began - 300 <= stamp_s <= now + 600, (
                f"{name} key {key!r} carries timestamp {stamp_s}, outside this run [{began}, {now}]"
            )


def _await_records(ctx, s3, bucket, prefixes, src, dst):
    """Read delivered objects until each prefix holds one with a src->dst record; keys per prefix."""
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    deadline = time.monotonic() + max(60.0, min(1500.0, left - 240.0))
    read: dict = {}
    while True:
        hits = {p: [] for p in prefixes}
        for p in prefixes:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=p):
                for obj in page.get("Contents", []):
                    k = obj["Key"]
                    if k not in read:
                        read[k] = _has_flow(s3, bucket, k, src, dst)
                    if read[k]:
                        hits[p].append(k)
        if all(hits.values()):
            return hits
        if time.monotonic() > deadline:
            raise AssertionError(
                f"probe flow {src}->{dst}:{PROBE_PORT} not delivered under every prefix; "
                f"objects read {sorted(read)!r}"
            )
        # poll-interval: S3 delivery runs on a 5-minute cycle; a read every 15 s costs nothing
        time.sleep(15)


def _has_flow(s3, bucket, key, src, dst) -> bool:
    if not key.endswith(".log.gz"):
        return False
    text = gzip.decompress(s3.get_object(Bucket=bucket, Key=key)["Body"].read()).decode()
    rows = [line.split(" ") for line in text.splitlines() if line.strip()]
    if not rows:
        return False
    col = {name: i for i, name in enumerate(rows[0])}
    return any(r[col["srcaddr"]] == src and r[col["dstaddr"]] == dst
               and r[col["dstport"]] == str(PROBE_PORT) for r in rows[1:])


def _tag_spec(ctx, kind, label):
    return [{"ResourceType": kind, "Tags": [
        {"Key": "Name", "Value": ctx.unique_name(f"sim2real-flpart-{label}-")},
        {"Key": "sim2real", "Value": CHECK}]}]


def _until_gone(fn, budget_s=600.0):
    """Delete with a bounded retry while a dependency is still detaching."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _make_bucket(ctx, s3, bucket):
    kwargs = {}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **kwargs)

    def drain_and_delete():
        for _ in range(8):
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if keys:
                    s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
            try:
                s3.delete_bucket(Bucket=bucket)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "NoSuchBucket":
                    return
                if code != "BucketNotEmpty":
                    raise
            # a delivery already in flight when the flow log was deleted can still land
            time.sleep(15)
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(drain_and_delete)


def _network(ctx, ec2, vpc_cidr, subnet_cidr):
    vpc_id = ec2.create_vpc(CidrBlock=vpc_cidr,
                            TagSpecifications=_tag_spec(ctx, "vpc", "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _until_gone(lambda: ec2.delete_vpc(VpcId=vpc_id)))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {INSTANCE_TYPE}; offered in {sorted(offered)!r}"

    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock=subnet_cidr, AvailabilityZone=zones[0],
                                  TagSpecifications=_tag_spec(ctx, "subnet", "sn"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _until_gone(lambda: ec2.delete_subnet(SubnetId=subnet_id)))

    groups = []
    for label in ("client", "server"):
        name = ctx.unique_name(f"sim2real-flpart-{label}-")
        gid = ec2.create_security_group(GroupName=name, Description="flow log partition probe",
                                        VpcId=vpc_id,
                                        TagSpecifications=_tag_spec(ctx, "security-group", label))["GroupId"]
        ctx.on_cleanup(lambda gid=gid: _until_gone(lambda: ec2.delete_security_group(GroupId=gid)))
        groups.append(gid)
    client_sg, server_sg = groups
    ec2.authorize_security_group_ingress(GroupId=server_sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": PROBE_PORT, "ToPort": PROBE_PORT,
        "UserIdGroupPairs": [{"GroupId": client_sg}]}])
    return subnet_id, client_sg, server_sg


def _flow_log(ctx, ec2, subnet_id, destination, options):
    out = ec2.create_flow_logs(
        ResourceIds=[subnet_id], ResourceType="Subnet", TrafficType="ALL",
        LogDestinationType="s3", LogDestination=destination, MaxAggregationInterval=60,
        DestinationOptions=options, TagSpecifications=_tag_spec(ctx, "vpc-flow-log", "fl"))
    ids = out.get("FlowLogIds") or []
    for fid in ids:
        ctx.on_cleanup(lambda fid=fid: ec2.delete_flow_logs(FlowLogIds=[fid]))
    assert len(ids) == 1 and not out.get("Unsuccessful"), (
        f"CreateFlowLogs to {destination!r} returned ids {ids!r}, unsuccessful {out.get('Unsuccessful')!r}"
    )
    assert re.fullmatch(r"fl-[0-9a-f]+", ids[0]), f"CreateFlowLogs returned id {ids[0]!r}, not fl-<hex>"
    return ids[0]


def _latest_al2023(ec2):
    images = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
        {"Name": "state", "Values": ["available"]}])["Images"]
    assert images, "no available Amazon Linux 2023 x86_64 image is published in this region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _launch(ctx, ec2, subnet_id, sg, user_data):
    """One instance; its terminate waits until it is gone so the subnet can be deleted."""
    res = ec2.run_instances(
        ImageId=_latest_al2023(ec2), InstanceType=INSTANCE_TYPE, MinCount=1, MaxCount=1,
        SubnetId=subnet_id, SecurityGroupIds=[sg], UserData=user_data,
        InstanceInitiatedShutdownBehavior="terminate",
        TagSpecifications=_tag_spec(ctx, "instance", "i") + _tag_spec(ctx, "volume", "vol"))
    inst = res["Instances"][0]
    iid = inst["InstanceId"]

    def terminate():
        try:
            ec2.terminate_instances(InstanceIds=[iid])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 300})

    ctx.on_cleanup(terminate)
    ec2.get_waiter("instance_running").wait(InstanceIds=[iid],
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 300})
    return inst["PrivateIpAddress"]


def _idle_script():
    # the instance powers itself off (and so terminates) if teardown never reaches it
    return "#!/bin/bash\nshutdown -h +50\n"


def _probe_script(server_ip):
    return f"""#!/bin/bash
shutdown -h +50
end=$(( $(date +%s) + 2700 ))
while [ "$(date +%s)" -lt "$end" ]; do
  timeout 3 bash -c 'exec 3<>/dev/tcp/{server_ip}/{PROBE_PORT}' 2>/dev/null
  sleep 5
done
"""


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
