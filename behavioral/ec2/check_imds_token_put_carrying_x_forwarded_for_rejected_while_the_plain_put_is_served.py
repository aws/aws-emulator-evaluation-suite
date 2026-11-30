"""imds-token-put-carrying-x-forwarded-for-rejected-while-the-plain-put-is-served."""
from __future__ import annotations

import base64
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "imds-token-put-carrying-x-forwarded-for-rejected-while-the-plain-put-is-served"
GROUP = "instance-metadata"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_NET = "10.91.0.0/16"
_SUBNET = "10.91.4.0/24"
_TTL = 120
_FORWARDED_FROM = "198.51.100.7"
_MARK = "S2R-XFFPROBE"
_BOOT_BUDGET_S = 900.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, want: float) -> float:
    """``want`` seconds, held under what the runner still allows the check."""
    left = ctx.time_left()
    return want if left is None else max(30.0, min(want, left - 120.0))


def _guest_script(nonce: str) -> str:
    """User data: probe IMDS from inside the guest and print one result line to the console.

    Token values never leave the guest; only status codes, lengths and the refusal itself do.
    """
    return f"""#!/bin/bash
I=http://169.254.169.254
T=$I/latest/api/token
ID=$I/latest/meta-data/instance-id
call() {{ curl -s -m 5 -o /tmp/b -D /tmp/h -w '%{{http_code}}' "$@"; }}
hdr() {{ grep -i "^$1:" /tmp/h | head -1 | cut -d: -f2- | tr -d ' \\r'; }}
p1=$(call -X PUT -H "X-aws-ec2-metadata-token-ttl-seconds: {_TTL}" $T)
tok=$(cat /tmp/b); p1len=${{#tok}}; p1ttl=$(hdr X-aws-ec2-metadata-token-ttl-seconds)
g1=$(call -H "X-aws-ec2-metadata-token: $tok" $ID); g1body=$(cat /tmp/b)
x=$(call -X PUT -H "X-aws-ec2-metadata-token-ttl-seconds: {_TTL}" \\
  -H "X-Forwarded-For: {_FORWARDED_FROM}" $T)
xbody=$(base64 -w0 /tmp/b); xlen=$(stat -c %s /tmp/b); xttl=$(hdr X-aws-ec2-metadata-token-ttl-seconds)
xct=$(hdr Content-Type)
u=$(call $ID)
p2=$(call -X PUT -H "X-aws-ec2-metadata-token-ttl-seconds: {_TTL}" $T)
line="{_MARK} {nonce} p1=$p1 p1len=$p1len p1ttl=$p1ttl g1=$g1 g1body=$g1body x=$x xlen=$xlen"
line="$line xttl=$xttl xct=$xct u=$u p2=$p2 xbody=$xbody end=1"
for n in 1 2 3; do echo "$line" > /dev/console; echo "$line"; sleep 20; done
"""


def _result(ec2, instance_id: str, nonce: str) -> dict | None:
    """The guest's result line for this run's nonce from the console output, or None."""
    raw = ec2.get_console_output(InstanceId=instance_id, Latest=True).get("Output") or ""
    try:
        text = base64.b64decode(raw).decode("utf-8", "replace")
    except ValueError:
        text = raw
    found = re.findall(rf"{_MARK} {re.escape(nonce)} (\S.*?end=1)", text)
    if not found:
        return None
    return dict(kv.split("=", 1) for kv in found[-1].split() if "=" in kv)


def _await_result(ec2, instance_id: str, nonce: str, budget_s: float) -> dict:
    """Poll the console until the guest has booted and printed its probe line."""
    deadline = time.monotonic() + budget_s
    while True:
        found = _result(ec2, instance_id, nonce)
        if found is not None:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the guest's IMDS probe line for nonce {nonce!r} never reached the instance's "
                f"console output within {budget_s:.0f}s")
        time.sleep(2)


def _zone(ec2) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available zone offers {_TYPE!r}; offered in {sorted(offered)!r}"
    return usable[0]


def _image(ec2) -> str:
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
                 {"Name": "state", "Values": ["available"]}],
    )["Images"]
    assert images, "no available Amazon Linux 2023 x86_64 image owned by amazon"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 200})


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """IMDS refuses a session-token PUT that carries an X-Forwarded-For header and issues no token,
    while the same PUT without it mints a token that reads the instance's own id.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-imdsxff-")
    nonce = uuid.uuid4().hex
    tagset = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]

    def spec(kind: str) -> list:
        return [{"ResourceType": kind, "Tags": tagset}]

    vpc_id = ec2.create_vpc(CidrBlock=_NET, TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET, AvailabilityZone=_zone(ec2),
        TagSpecifications=spec("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s),
                             "InvalidSubnetID.NotFound"))

    # No ingress at all and no route out of the VPC: the guest talks only to its link-local IMDS.
    sg_id = ec2.create_security_group(
        GroupName=name, VpcId=vpc_id, Description="sim2real imds header probe, no ingress",
        TagSpecifications=spec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=sg_id: ec2.delete_security_group(GroupId=g),
                             "InvalidGroup.NotFound"))

    instance_id = ec2.run_instances(
        ImageId=_image(ec2), InstanceType=_TYPE, MinCount=1, MaxCount=1,
        SubnetId=subnet_id, SecurityGroupIds=[sg_id], UserData=_guest_script(nonce),
        MetadataOptions={"HttpTokens": "required", "HttpEndpoint": "enabled",
                         "HttpPutResponseHopLimit": 1},
        TagSpecifications=spec("instance") + spec("volume"),
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda i=instance_id: _terminate(ec2, i),
                             "InvalidInstanceID.NotFound"))

    probe = _await_result(ec2, instance_id, nonce, _budget(ctx, _BOOT_BUDGET_S))

    # The positive control: the plain PUT mints a token that reads this instance's own id.
    assert probe["p1"] == "200", f"a plain token PUT must answer 200, got {probe!r}"
    assert int(probe["p1len"]) > 0, f"the plain token PUT must return a token body, got {probe!r}"
    assert probe["p1ttl"] == str(_TTL), (
        f"the token response must echo its TTL header as {_TTL}, got {probe['p1ttl']!r}: {probe!r}")
    assert probe["g1"] == "200" and probe["g1body"] == instance_id, (
        f"the minted token must read the instance id with 200; expected id of shape i-..., got "
        f"status {probe['g1']!r} and a body equal to the launched id: "
        f"{probe['g1body'] == instance_id}")

    # The refusal: the same PUT plus X-Forwarded-For.
    refusal = base64.b64decode(probe["xbody"]).decode("utf-8", "replace")
    assert probe["x"] == "403", (
        f"a token PUT carrying X-Forwarded-For must be refused with 403, got {probe['x']!r}; "
        f"body {refusal!r}, probe {probe!r}")
    assert probe["xct"] == "text/plain", (
        f"the refusal must be served as text/plain, got {probe['xct']!r}: {probe!r}")
    # The refusal issues no token: an empty body and no TTL header.
    assert probe["xlen"] == "0" and refusal == "", (
        f"the refused PUT must return an empty body, got {probe['xlen']} bytes: {refusal!r}")
    assert probe["xttl"] == "", (
        f"the refused PUT must carry no token TTL header, got {probe['xttl']!r}: {probe!r}")

    # Token enforcement is still in force, and the plain PUT is still served after the refusal.
    assert probe["u"] == "401", f"a GET with no token must answer 401, got {probe['u']!r}"
    assert probe["p2"] == "200", (
        f"a plain token PUT after the refused one must still answer 200, got {probe['p2']!r}")

    described = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    assert described["MetadataOptions"]["HttpTokens"] == "required", (
        f"the instance must report HttpTokens='required', got {described['MetadataOptions']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
