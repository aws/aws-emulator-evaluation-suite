"""native-influxdb-http-protocol-round-trip."""
from __future__ import annotations

import secrets
import time

from behavioral_harness import tags

CHECK = "native-influxdb-http-protocol-round-trip"
GROUP = "native-protocol"
SERVICES = ["timestream-influxdb"]


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:endpoint", "net:private", "plane:data")
def run(ctx) -> None:
    """An AVAILABLE DB instance serves the InfluxDB v2 HTTP API: /health passes, sign-in returns 204, a line-protocol
    write returns 204 and a Flux query returns the written value."""
    import requests

    net = _ensure_network(ctx)
    influx = ctx.client("timestream-influxdb")
    name = ctx.unique_name("sim2real-native-")
    username = "sim2realadmin"
    # CreateDbInstance accepts only [a-zA-Z0-9]+ (8-64 characters) for the password.
    password = "S2r" + secrets.token_hex(16)
    org = "sim2realorg"
    bucket = "sim2real-bucket"
    created = influx.create_db_instance(
        name=name,
        username=username,
        password=password,
        organization=org,
        bucket=bucket,
        dbInstanceType="db.influx.medium",
        vpcSubnetIds=net["subnet_ids"],
        vpcSecurityGroupIds=[net["security_group_id"]],
        allocatedStorage=20,
        dbStorageType="InfluxIOIncludedT1",
        deploymentType="SINGLE_AZ",
        publiclyAccessible=False,
        networkType="IPV4",
        tags={"sim2real-check": CHECK},
    )
    instance_id = created["id"]
    ctx.on_cleanup(lambda: _delete_instance_if_present(ctx, instance_id))

    available = _poll_until(
        lambda: influx.get_db_instance(identifier=instance_id),
        lambda r: r["status"] in ("AVAILABLE", "FAILED"),
        timeout_s=2400,
        interval_s=30,
    )
    assert available["status"] == "AVAILABLE", (
        f"expected DB instance to reach AVAILABLE, got {available['status']!r} "
        f"(details={available.get('endpoint')!r})"
    )
    endpoint = available["endpoint"]
    port = available["port"]
    base_url = ctx.endpoint_url(f"{endpoint}:{port}")

    health = _poll_until(
        lambda: _safe_get(requests, f"{base_url}/health"),
        lambda resp: resp is not None and resp.status_code == 200,
        timeout_s=300,
        interval_s=10,
    )
    body = health.json()
    assert body.get("status") == "pass", f"unexpected /health payload: {body!r}"

    session = requests.Session()
    signin = session.post(f"{base_url}/api/v2/signin", auth=(username, password), timeout=15)
    assert signin.status_code == 204, f"signin failed: {signin.status_code} {signin.text[:200]!r}"

    line = f"sim2real_measurement,host=check value=42 {int(time.time() * 1e9)}"
    write = session.post(
        f"{base_url}/api/v2/write",
        params={"org": org, "bucket": bucket, "precision": "ns"},
        data=line.encode("utf-8"),
        headers={"Content-Type": "text/plain; charset=utf-8"},
        timeout=15,
    )
    assert write.status_code == 204, f"write failed: {write.status_code} {write.text[:200]!r}"

    flux = (
        f'from(bucket:"{bucket}") |> range(start: -5m) '
        f'|> filter(fn: (r) => r._measurement == "sim2real_measurement")'
    )
    query = _poll_until(
        lambda: session.post(
            f"{base_url}/api/v2/query",
            params={"org": org},
            data=flux,
            headers={"Content-Type": "application/vnd.flux", "Accept": "application/csv"},
            timeout=15,
        ),
        lambda resp: resp.status_code == 200 and "sim2real_measurement" in resp.text,
        timeout_s=60,
        interval_s=5,
    )
    assert "42" in query.text, f"written value not found in query result: {query.text[:500]!r}"


def _safe_get(requests, url):
    try:
        return requests.get(url, timeout=10)
    except requests.exceptions.RequestException:
        return None


def _delete_instance_if_present(ctx, instance_id):
    from botocore.exceptions import ClientError

    influx = ctx.client("timestream-influxdb")
    try:
        influx.delete_db_instance(identifier=instance_id)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _poll_until(probe, predicate, *, timeout_s, interval_s):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"condition not met within {timeout_s}s (last={last!r})")


def _ensure_network(ctx):
    """Two private subnets of the check's network and a security group admitting only the runner on 8086."""
    ec2 = ctx.client("ec2")
    net = ctx.network()
    vpc_id = net.vpc_id
    subnet_ids = net.private_subnet_ids[:2]
    sg_name = ctx.unique_name("sim2real-influxdb-sg-")
    sg_id = ec2.create_security_group(
        GroupName=sg_name,
        Description="sim2real timestream-influxdb behavioral check",
        VpcId=vpc_id,
        TagSpecifications=[
            {
                "ResourceType": "security-group",
                "Tags": [{"Key": "sim2real-check", "Value": CHECK}],
            }
        ],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg_when_free(ec2, sg_id))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(8086)])
    return {"vpc_id": vpc_id, "subnet_ids": subnet_ids, "security_group_id": sg_id}


def _delete_sg_when_free(ec2, sg_id, timeout_s=900.0):
    """Delete the group, retrying while the deleted instance's network interfaces still hold it."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    while True:
        try:
            ec2.delete_security_group(GroupId=sg_id)
            return
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
        time.sleep(20)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
