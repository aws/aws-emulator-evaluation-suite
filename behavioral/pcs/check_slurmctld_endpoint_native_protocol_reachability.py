"""slurmctld-endpoint-native-protocol-reachability."""
from __future__ import annotations

import io
import json
import time
import zipfile
from pathlib import Path

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "slurmctld-endpoint-native-protocol-reachability"
GROUP = "native-protocol"
SERVICES = ["pcs"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An ACTIVE PCS cluster's SLURMCTLD endpoint accepts a TCP connection at the IP and port GetCluster
    reports, tested from a Lambda function inside the cluster's VPC (the endpoint has no public
    route)."""
    # One teardown deadline per run, started by the first teardown that runs.
    teardown_deadline: dict = {}
    pcs = ctx.client("pcs")
    net = ctx.network()
    probe = _probe_open(ctx, net, teardown_deadline)
    subnet_id, vpc_id = net.subnet_ids[0], net.vpc_id
    cluster_name = ctx.unique_name("sim2real-slurmnet").replace("_", "-")
    security_group_id = _create_reachability_security_group(ctx, vpc_id, cluster_name, probe)
    ctx.on_cleanup(lambda: _delete_security_group(ctx, security_group_id, teardown_deadline))

    create_resp = pcs.create_cluster(
        clusterName=cluster_name,
        scheduler={"type": "SLURM", "version": "25.05"},
        size="SMALL",
        networking={"subnetIds": [subnet_id], "securityGroupIds": [security_group_id]},
    )
    cluster_id = create_resp["cluster"]["id"]
    ctx.on_cleanup(lambda: _delete_cluster_best_effort(ctx, cluster_id, teardown_deadline))

    cluster = _poll_until(
        lambda: pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"],
        lambda c: c["status"] in ("ACTIVE", "CREATE_FAILED"),
        timeout_s=2400.0,
        interval_s=20.0,
    )
    assert cluster["status"] == "ACTIVE", f"cluster reached {cluster['status']} instead of ACTIVE"

    slurmctld = next((e for e in cluster.get("endpoints", []) if e["type"] == "SLURMCTLD"), None)
    assert slurmctld is not None, f"ACTIVE cluster reported no SLURMCTLD endpoint: {cluster.get('endpoints')}"
    port = int(slurmctld["port"])
    candidate_ips = [ip for ip in (slurmctld.get("publicIpAddress"), slurmctld.get("privateIpAddress")) if ip]
    assert candidate_ips, f"SLURMCTLD endpoint has no usable IP address: {slurmctld}"

    # Each candidate address gets one TCP connect and no command: slurmctld speaks Slurm's own
    # protocol, and an accepted connection is the claim.
    results = {ip: _probe_call(ctx, probe, ip, port, [{"tls": False, "commands": []}])[0] for ip in candidate_ips}
    _probe_release(ctx, probe)
    reachable = any(r["error"] is None for r in results.values())

    if not reachable:
        raise AssertionError(
            "SLURMCTLD control-plane endpoint "
            f"({candidate_ips}:{port}) is not reachable from inside the cluster's own VPC: "
            f"{ {ip: r['error'] for ip, r in results.items()} }. A real Slurm controller listens "
            "there; a control plane that fakes ACTIVE status and endpoint data does not."
        )

    pcs.delete_cluster(clusterIdentifier=cluster_id)
    _poll_until(lambda: _get_cluster_or_none(pcs, cluster_id), lambda c: c is None, timeout_s=1200.0, interval_s=20.0)
    # Lambda can hold the released probe's interface longer than the cleanup budget, so the
    # body's remaining time drains it too; the teardown still requires it gone.
    left = ctx.time_left()
    _drain_probe_enis(ctx, probe["sg"], time.monotonic() + (0.0 if left is None else max(0.0, left - 30.0)))


def _create_reachability_security_group(ctx, vpc_id: str, cluster_name: str, probe: dict) -> str:
    """PCS's CreateCluster rejects a networking config with no securityGroupIds (ValidationException:
    "1 or more required parameters are missing in [networking.subnetIds,
    networking.securityGroupIds]") -- the docs (working-with_security-groups) mandate the ENI's
    security group allow all traffic from itself and all traffic outbound. This check additionally
    admits TCP from the in-VPC probe's group, and from nothing else, so the reachability test has a
    real chance of a positive result instead of failing on the security group alone."""
    ec2 = ctx.client("ec2")
    sg_name = ctx.unique_name("sim2real-slurmnet-sg-")
    sg_id = ec2.create_security_group(
        GroupName=sg_name,
        Description="sim2real PCS slurmctld reachability test ENI security group",
        VpcId=vpc_id,
        TagSpecifications=[
            {
                "ResourceType": "security-group",
                "Tags": [{"Key": "Name", "Value": sg_name}, {"Key": "sim2real-cluster", "Value": cluster_name}],
            }
        ],
    )["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[
            {"IpProtocol": "-1", "UserIdGroupPairs": [{"GroupId": sg_id}]},
            {"IpProtocol": "tcp", "FromPort": 0, "ToPort": 65535, "UserIdGroupPairs": [{"GroupId": probe["sg"]}]},
        ],
    )
    return sg_id


#: The suite's 900 s cleanup budget less a margin, shared by every teardown of one run.
_CLEANUP_S = 870.0


def _cleanup_deadline(teardown_deadline) -> float:
    """The one deadline all of this run's teardowns share, started by the first to ask."""
    return teardown_deadline.setdefault("t", time.monotonic() + _CLEANUP_S)


def _delete_security_group(ctx, sg_id: str, teardown_deadline, timeout_s: float = 600.0) -> None:
    """Delete the cluster's group, retrying while the cluster's ENI still holds it."""
    ec2 = ctx.client("ec2")
    deadline = min(time.monotonic() + timeout_s, _cleanup_deadline(teardown_deadline))
    while True:
        try:
            ec2.delete_security_group(GroupId=sg_id)
            return
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or time.monotonic() >= deadline:
                raise
        time.sleep(2.0)


def _poll_until(probe, predicate, timeout_s=1800.0, interval_s=15.0):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"condition not met within {timeout_s}s; last value={last!r}")


def _get_cluster_or_none(pcs, cluster_id):
    try:
        return pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"]
    except ClientError as e:
        if e.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _delete_cluster_best_effort(ctx, cluster_id, teardown_deadline, timeout_s=1200.0, interval_s=2.0) -> None:
    """Delete the cluster once it has settled, and wait until it is gone, so its ENI releases the group."""
    pcs = ctx.client("pcs")
    deadline = min(time.monotonic() + timeout_s, _cleanup_deadline(teardown_deadline))
    while True:
        cluster = _get_cluster_or_none(pcs, cluster_id)
        if cluster is None:
            return
        if cluster["status"] in ("ACTIVE", "SUSPENDED", "CREATE_FAILED", "UPDATE_FAILED"):
            try:
                pcs.delete_cluster(clusterIdentifier=cluster_id)
            except ClientError as e:
                if e.response["Error"]["Code"] not in ("ResourceNotFoundException", "ConflictException"):
                    raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"PCS cluster {cluster_id} was not deleted by the cleanup deadline (last {cluster['status']})")
        time.sleep(interval_s)


# ===== the in-VPC RESP probe =====
#
# The endpoint answers only inside its VPC, so the connection is made there by a Lambda function
# in the run's network. The function has its own security group, which the cluster's group admits
# besides itself. The handler only drives sockets and reports what came back; every assertion
# lives in this file. It speaks RESP2 by hand, so it needs nothing beyond the Python
# standard library.

_PROBE_SRC = r'''
import socket, ssl


def _encode(args):
    out = [b"*%d\r\n" % len(args)]
    for arg in args:
        raw = arg.encode() if isinstance(arg, str) else bytes(arg)
        out.append(b"$%d\r\n%s\r\n" % (len(raw), raw))
    return b"".join(out)


class _Reader:
    def __init__(self, sock):
        self.sock, self.buf = sock, b""

    def _fill(self):
        chunk = self.sock.recv(65536)
        if not chunk:
            raise EOFError("the server closed the connection")
        self.buf += chunk

    def line(self):
        while b"\r\n" not in self.buf:
            self._fill()
        head, self.buf = self.buf.split(b"\r\n", 1)
        return head

    def exact(self, n):
        while len(self.buf) < n + 2:
            self._fill()
        data, self.buf = self.buf[:n], self.buf[n + 2:]
        return data

    def reply(self):
        head = self.line()
        kind, rest = head[:1], head[1:].decode("utf-8", "backslashreplace")
        if kind in (b"+", b"-"):
            return kind.decode() + rest
        if kind == b":":
            return int(rest)
        if kind == b"$":
            n = int(rest)
            return None if n < 0 else "$" + self.exact(n).decode("utf-8", "backslashreplace")
        if kind == b"*":
            n = int(rest)
            return None if n < 0 else [self.reply() for _ in range(n)]
        raise ValueError("not a RESP2 reply: %r" % head[:60])


_TRUST = {"verify": True, "ca_pem": None}


def _connect(host, port, tls):
    sock = socket.create_connection((host, port), timeout=10)
    if not tls:
        return sock
    context = ssl.create_default_context(cadata=_TRUST["ca_pem"])
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context.wrap_socket(sock, server_hostname=host)


def _session(host, port, spec):
    out = {"replies": [], "error": None}
    try:
        sock = _connect(host, port, spec.get("tls", True))
    except Exception as exc:
        out["error"] = "connect: %s: %s" % (type(exc).__name__, exc)
        return out
    try:
        reader = _Reader(sock)
        for command in spec["commands"]:
            sock.sendall(_encode(command))
            out["replies"].append(reader.reply())
    except Exception as exc:
        out["error"] = "%s: %s" % (type(exc).__name__, exc)
    finally:
        sock.close()
    return out


def handler(event, context):
    host, port = event["host"], int(event["port"])
    _TRUST.update(verify=event["verify"], ca_pem=event["ca_pem"])
    return {"sessions": [_session(host, port, s) for s in event["sessions"]]}
'''

_LAMBDA_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
)
_VPC_EXEC = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
_FN_TIMEOUT_S = 120
#: Lambda releases a deleted function's network interfaces asynchronously, in up to 20 minutes
#: or sometimes longer, so the function is deleted as soon as the last session has run; the
#: teardown's wait for them is bounded by the suite's cleanup budget.
_ENI_WAIT_S = 870


def _err(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Code", "")


def _zip(src: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", src)
    return buf.getvalue()


def _probe_open(ctx, net, teardown_deadline) -> dict:
    """Deploy the probe into the run's network with its own security group.

    Returns ``{"fn": <function name>, "sg": <group id>}``; the cache's group admits ``sg``. The
    teardown is registered before the first create. One subnet is enough to reach the whole VPC,
    and it keeps Lambda to one network interface.
    """
    ec2, iam, lam = ctx.client("ec2"), ctx.client("iam"), ctx.client("lambda")
    name = ctx.unique_name("sim2real-invpc-probe-")
    probe = {"fn": name, "role": name, "sg": None}
    ctx.on_cleanup(lambda: _probe_close(ctx, probe, teardown_deadline))
    probe["sg"] = ec2.create_security_group(
        GroupName=name,
        Description="sim2real in-VPC data-plane probe",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    role_arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=_LAMBDA_TRUST,
        Description="sim2real in-VPC data-plane probe",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    iam.attach_role_policy(RoleName=name, PolicyArn=_VPC_EXEC)
    # create_role returns before Lambda can assume the role, and no API reports when it can, so
    # the bounded retry sits on the first call that needs it.
    deadline = time.monotonic() + 180
    while True:
        try:
            lam.create_function(
                FunctionName=name,
                Runtime="python3.12",
                Role=role_arn,
                Handler="index.handler",
                Code={"ZipFile": _zip(_PROBE_SRC)},
                Timeout=_FN_TIMEOUT_S,
                MemorySize=256,
                VpcConfig={"SubnetIds": net.subnet_ids[:1], "SecurityGroupIds": [probe["sg"]]},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if _err(exc) != "InvalidParameterValueException" or time.monotonic() >= deadline:
                raise
            time.sleep(5)
    deadline = time.monotonic() + 600
    while (cfg := lam.get_function_configuration(FunctionName=name))["State"] == "Pending":
        assert time.monotonic() < deadline, f"probe function {name} never left Pending"
        time.sleep(5)
    assert cfg["State"] == "Active", f"probe function {name} is {cfg['State']!r}: {cfg.get('StateReason')!r}"
    return probe


def _probe_call(ctx, probe: dict, host: str, port: int, sessions: list) -> list:
    """Run RESP ``sessions`` against ``host:port`` from inside the VPC; one result per session.

    A session is ``{"tls": bool, "commands": [[arg, ...], ...]}``; its result is
    ``{"replies": [...], "error": str | None}``. The function runs inside the VPC, so it dials the
    endpoint as published. A TLS session encrypts without verifying the
    server's identity; the ``verify`` and ``ca_pem`` fields carry ``ctx.http_verify`` to the
    handler, which records them and never verifies against them.
    """
    port = int(port)
    verify = ctx.http_verify
    payload = {
        "host": host,
        "port": port,
        "sessions": sessions,
        "verify": verify is not False,
        "ca_pem": Path(verify).read_text() if isinstance(verify, str) else None,
    }
    lam = ctx.client("lambda", config=Config(read_timeout=_FN_TIMEOUT_S + 60))
    resp = lam.invoke(FunctionName=probe["fn"], Payload=json.dumps(payload).encode())
    out = json.loads(resp["Payload"].read())
    assert "FunctionError" not in resp, f"the in-VPC probe raised: {out!r}"
    return out["sessions"]


def _probe_release(ctx, probe: dict) -> None:
    """Delete the function once the last session has run, so Lambda starts releasing its network
    interface while the rest of the check runs and tears down; ``_probe_close`` waits for it."""
    try:
        ctx.client("lambda").delete_function(FunctionName=probe["fn"])
    except ClientError as exc:
        if _err(exc) != "ResourceNotFoundException":
            raise


def _drain_probe_enis(ctx, sg: str, deadline: float) -> tuple[list, list]:
    """Delete the probe group's detached interfaces until none is left or the deadline passes;
    an attached one waits for Lambda. Returns the interfaces still present and refused deletes."""
    ec2 = ctx.client("ec2")
    refused, enis = [], []
    while True:
        enis = ec2.describe_network_interfaces(Filters=[{"Name": "group-id", "Values": [sg]}])["NetworkInterfaces"]
        if not enis or time.monotonic() >= deadline:
            return enis, refused
        for eni in enis:
            if eni["Status"] == "available":
                try:
                    ec2.delete_network_interface(NetworkInterfaceId=eni["NetworkInterfaceId"])
                except ClientError as exc:
                    refused.append(f"{eni['NetworkInterfaceId']}: {_err(exc)}")
        time.sleep(2)


def _probe_close(ctx, probe: dict, teardown_deadline) -> None:
    """Delete the function, wait for its network interface to go, then its group, role and logs.

    Every step runs; the failures are raised together at the end.
    """
    ec2, iam, lam, logs = (ctx.client(s) for s in ("ec2", "iam", "lambda", "logs"))
    name, sg = probe["fn"], probe["sg"]

    def enis_gone():
        enis, refused = _drain_probe_enis(
            ctx, sg, min(time.monotonic() + _ENI_WAIT_S, _cleanup_deadline(teardown_deadline))
        )
        if not enis:
            return
        raise AssertionError(
            f"interfaces still in {sg} at the cleanup deadline: "
            f"{[(e['NetworkInterfaceId'], e['Status']) for e in enis]}; refused deletes: {refused}"
        )

    def group_gone():
        # A missing group is not success: the probe created it and only this step deletes it, so a
        # missing group means something else did, which the teardown reports.
        deadline = min(time.monotonic() + 300, _cleanup_deadline(teardown_deadline))
        while True:
            try:
                ec2.delete_security_group(GroupId=sg)
                return
            except ClientError as exc:
                if _err(exc) != "DependencyViolation" or time.monotonic() >= deadline:
                    raise
            time.sleep(2)

    steps = [(f"function {name}", lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")]
    if sg:
        steps += [(f"interfaces of {sg}", enis_gone, None), (f"security group {sg}", group_gone, "InvalidGroup.NotFound")]
    steps += [
        (f"policy of role {name}", lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_VPC_EXEC), "NoSuchEntity"),
        (f"role {name}", lambda: iam.delete_role(RoleName=name), "NoSuchEntity"),
        (
            f"log group of {name}",
            lambda: logs.delete_log_group(logGroupName=f"/aws/lambda/{name}"),
            "ResourceNotFoundException",
        ),
    ]
    failures = []
    for what, delete, gone in steps:
        try:
            delete()
        except ClientError as exc:
            if _err(exc) != gone:
                failures.append(f"{what}: {exc!r}")
        except Exception as exc:  # noqa: BLE001 - raised below, once every step was tried
            failures.append(f"{what}: {exc!r}")
    if failures:
        raise AssertionError(f"probe teardown left {len(failures)} resource(s): {failures}")

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
