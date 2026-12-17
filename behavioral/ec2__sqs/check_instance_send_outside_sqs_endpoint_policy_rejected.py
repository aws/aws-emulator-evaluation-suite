"""instance-send-outside-sqs-endpoint-policy-rejected."""
from __future__ import annotations

import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "instance-send-outside-sqs-endpoint-policy-rejected"
GROUP = "instance-to-queue"
SERVICES = ["ec2", "sqs"]

_TYPE = "t3.micro"
_IMAGE_NAME = "al2023-ami-2023.*-kernel-*-x86_64"
_GONE = "AWS.SimpleQueueService.NonExistentQueue"
# The AWS CLI's framing of a service error: its code, the operation, then the service's message.
_CLI_ERROR = re.compile(r"An error occurred \((?P<code>[^)]+)\) when calling the (?P<op>\w+) "
                        r"operation(?: \(reached max retries: \d+\))?: (?P<message>.*)", re.S)


def _until(ctx, read, done, what: str, cap_s: float):
    """Read until ``done`` holds, bounded by ``cap_s`` and the check's remaining time."""
    left = ctx.time_left()
    limit = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    end = time.monotonic() + limit
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what}: last read {value!r} after {limit:.0f}s")
        time.sleep(2)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise
    return run_undo


def _tagged(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name},
                                            {"Key": "Name", "Value": name}]}]


def _drop_endpoint(ctx, ec2, endpoint_id: str) -> None:
    ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id])
    _until(ctx, lambda: [e["State"] for e in ec2.describe_vpc_endpoints(Filters=[
        {"Name": "vpc-endpoint-id", "Values": [endpoint_id]}])["VpcEndpoints"]],
        lambda states: states in ([], ["deleted"]), "interface endpoint deletion", 300)


def _terminate(ctx, ec2, ids: list) -> None:
    ec2.terminate_instances(InstanceIds=ids)
    _until(ctx, lambda: [i["State"]["Name"] for r in ec2.describe_instances(InstanceIds=ids)[
        "Reservations"] for i in r["Instances"]],
        lambda states: all(s == "terminated" for s in states), "instance termination", 400)


def _guest_script(region: str, host: str, allowed: str, blocked: str) -> str:
    """Sends a probe to the allowed queue, then reports that send's response and the refused one."""
    cli = f"aws sqs send-message --region {region} --endpoint-url https://{host} --output json"
    return f"""#!/bin/bash
TOK=$(curl -sS -X PUT http://169.254.169.254/latest/api/token -H "X-aws-ec2-metadata-token-ttl-seconds: 600")
IID=$(curl -sS -H "X-aws-ec2-metadata-token: $TOK" http://169.254.169.254/latest/meta-data/instance-id)
for i in 1 2 3 4 5 6 7 8 9 10; do
  if SENT=$({cli} --queue-url {allowed} --message-body "probe:$IID" 2>/dev/null); then break; fi
  sleep 15
done
AWS_MAX_ATTEMPTS=1 {cli} --queue-url {blocked} --message-body "probe:$IID" >/dev/null 2>/tmp/refused
RC=$?
REPORT=$(printf '%s' "$SENT" | python3 -c 'import json,sys; s=json.load(sys.stdin); print(json.dumps({{"sent": s, "rc": int(sys.argv[1]), "stderr": open("/tmp/refused").read().strip()}}))' "$RC")
{cli} --queue-url {allowed} --message-body "report:$REPORT"
"""


def _drain(sqs, url: str) -> list:
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
                              MessageSystemAttributeNames=["SenderId"]).get("Messages", [])
    for m in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return got


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An instance's SendMessage through an SQS interface endpoint returns the MD5 and MessageId of
    the delivered message, and its send to a queue the endpoint policy omits is AccessDenied.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-internetwork-traffic-privacy.html
    """
    ec2, sqs, iam = ctx.client("ec2"), ctx.client("sqs"), ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-sqsvpce-")

    urls, arns = {}, {}
    for side in ("allowed", "blocked"):
        url = sqs.create_queue(QueueName=f"{name}-{side}", tags={"sim2real": name})["QueueUrl"]
        ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))
        urls[side] = url
        arns[side] = sqs.get_queue_attributes(
            QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                     "Principal": {"Service": "ec2.amazonaws.com"}}]}
    role_id = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                              Tags=[{"Key": "sim2real", "Value": name}])["Role"]["RoleId"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    # The role may send to both queues: only the endpoint policy tells them apart.
    iam.put_role_policy(RoleName=name, PolicyName="send", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage",
                                                "Resource": sorted(arns.values())}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="send"),
                             "NoSuchEntity"))
    profile_arn = iam.create_instance_profile(
        InstanceProfileName=name, Tags=[{"Key": "sim2real", "Value": name}])["InstanceProfile"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=name, RoleName=name), "NoSuchEntity"))

    net = ctx.network()
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_TYPE}; offered {sorted(offered)!r}"
    subnet = net.subnets[zones[0]]

    groups = {}
    for side in ("host", "endpoint"):
        gid = ec2.create_security_group(
            GroupName=f"{name}-{side}", Description=f"sqs endpoint check {side}", VpcId=net.vpc_id,
            TagSpecifications=_tagged("security-group", name))["GroupId"]
        ctx.on_cleanup(_teardown(lambda g=gid: ec2.delete_security_group(GroupId=g),
                                 "InvalidGroup.NotFound"))
        groups[side] = gid
    ec2.authorize_security_group_ingress(GroupId=groups["endpoint"], IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
        "UserIdGroupPairs": [{"GroupId": groups["host"]}]}])

    service = f"com.amazonaws.{ctx.region}.sqs"
    listed = ec2.describe_vpc_endpoint_services(ServiceNames=[service])["ServiceNames"]
    assert listed == [service], f"DescribeVpcEndpointServices listed {listed!r} for {service!r}"
    endpoint_policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": "*", "Action": "sqs:SendMessage",
        "Resource": arns["allowed"]}]}
    endpoint_id = ec2.create_vpc_endpoint(
        VpcEndpointType="Interface", VpcId=net.vpc_id, ServiceName=service, SubnetIds=[subnet],
        SecurityGroupIds=[groups["endpoint"]], PrivateDnsEnabled=False,
        PolicyDocument=json.dumps(endpoint_policy),
        TagSpecifications=_tagged("vpc-endpoint", name))["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(lambda: _drop_endpoint(ctx, ec2, endpoint_id))
    endpoint = _until(ctx, lambda: ec2.describe_vpc_endpoints(
        VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0],
        lambda e: e["State"] == "available", "interface endpoint becoming available", 600)
    host = endpoint["DnsEntries"][0]["DnsName"]

    images = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": [_IMAGE_NAME]}, {"Name": "state", "Values": ["available"]},
        {"Name": "architecture", "Values": ["x86_64"]}])["Images"]
    assert images, f"no available Amazon-owned image matches {_IMAGE_NAME!r}"
    image = max(images, key=lambda i: i["CreationDate"])["ImageId"]

    script = _guest_script(ctx.region, host, urls["allowed"], urls["blocked"])
    launched: list = []
    ctx.on_cleanup(lambda: launched and _terminate(ctx, ec2, list(launched)))
    for attempt in range(8):
        try:
            launched.append(ec2.run_instances(
                ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1, UserData=script,
                IamInstanceProfile={"Arn": profile_arn}, MetadataOptions={"HttpTokens": "required"},
                NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet,
                                    "Groups": [groups["host"]], "AssociatePublicIpAddress": False}],
                TagSpecifications=_tagged("instance", name) + _tagged("volume", name),
            )["Instances"][0]["InstanceId"])
            break
        except ClientError as exc:
            # A new instance profile is not usable by RunInstances until it propagates.
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))
    instance = launched[0]

    received: list = []
    _until(ctx, lambda: received.extend(_drain(sqs, urls["allowed"])) or received,
           lambda got: any(m["Body"].startswith("report:") for m in got),
           "the instance's report on the allowed queue", 900)
    probes = [m for m in received if m["Body"] == f"probe:{instance}"]
    reports = [m for m in received if m["Body"].startswith("report:")]
    assert len(probes) == 1 and len(reports) == 1, (
        f"the allowed queue held {len(probes)} probe(s) and {len(reports)} report(s) "
        f"among {len(received)} message(s)")
    probe = probes[0]
    report = json.loads(reports[0]["Body"][len("report:"):])

    body_md5 = hashlib.md5(probe["Body"].encode()).hexdigest()
    assert report["sent"]["MD5OfMessageBody"] == body_md5 == probe["MD5OfBody"], (
        f"SendMessage returned MD5 {report['sent']['MD5OfMessageBody']!r}, the delivered body "
        f"hashes to {body_md5!r} and ReceiveMessage reported {probe['MD5OfBody']!r}")
    assert report["sent"]["MessageId"] == probe["MessageId"], (
        f"SendMessage returned MessageId {report['sent']['MessageId']!r}, the delivered message "
        f"has {probe['MessageId']!r}")
    assert probe["Attributes"]["SenderId"] == f"{role_id}:{instance}", (
        "the probe's SenderId is not the instance role's id and the instance id: "
        f"{len(probe['Attributes']['SenderId'])} characters")

    assert report["rc"] != 0, f"the send outside the endpoint policy exited {report['rc']!r}"
    framed = _CLI_ERROR.search(report["stderr"])
    assert framed, f"the refused send printed no service error: {report['stderr']!r}"
    got = (framed["code"], framed["op"])
    assert got == ("AccessDenied", "SendMessage"), f"the refused send reported {got!r}"
    message = framed["message"].strip()
    for part in ("is not authorized to perform: sqs:sendmessage",
                 "because no VPC endpoint policy allows the sqs:sendmessage action",
                 instance, arns["blocked"]):
        assert part in message, f"the refused send's message lacks {part!r}: {message!r}"

    depth = sqs.get_queue_attributes(QueueUrl=urls["blocked"], AttributeNames=[
        "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"])["Attributes"]
    assert depth == {"ApproximateNumberOfMessages": "0",
                     "ApproximateNumberOfMessagesNotVisible": "0"}, (
        f"the queue outside the endpoint policy reports {depth!r}")
    stray = _drain(sqs, urls["blocked"])
    assert stray == [], f"{len(stray)} message(s) reached the queue outside the endpoint policy"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
