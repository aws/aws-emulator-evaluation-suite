"""ekscc-active-cluster-serves-kubernetes-api-at-pinned-version-to-its-creator."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import tempfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "ekscc-active-cluster-serves-kubernetes-api-at-pinned-version-to-its-creator"
GROUP = "data-plane"
SERVICES = ["eks"]

#: Measured 445-537 s from CreateCluster to ACTIVE for three 1.33 clusters in one account.
_ACTIVE_DEADLINE_S = 1200

# A real-backend data-plane FAIL marker, shared wording across kubectl-based checks, so a runner
# classifies a missing Kubernetes API as a fidelity failure rather than an environment error.
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:native", "plane:data")
def run(ctx) -> None:
    """Once ACTIVE, the cluster serves a working Kubernetes API to its creator at the pinned minor.

    The endpoint, CA bundle, reported version, built-in namespaces and creator identity are all
    asserted directly against the live API server, not just DescribeCluster's own response.
    """
    require_tools("aws", "kubectl")
    eks = ctx.client("eks")
    subnets = _eks_subnets(ctx)
    name = ctx.unique_name("sim2real-ekscc-")
    _cluster(ctx, eks, name, _role(ctx), subnets)

    got = _poll(lambda: eks.describe_cluster(name=name)["cluster"],
                lambda c: c["status"] in ("ACTIVE", "FAILED"), timeout_s=_ACTIVE_DEADLINE_S,
                interval_s=20.0, description=f"cluster {name} reached a terminal state")
    assert got["status"] == "ACTIVE", f"cluster {name} ended {got['status']!r}: {got.get('health')!r}"
    assert got["version"] == _K8S_VERSION, (
        f"CreateCluster requested version={_K8S_VERSION!r} but DescribeCluster reports "
        f"{got.get('version')!r}")
    assert got["endpoint"].startswith("https://"), f"endpoint {got.get('endpoint')!r} is not https"
    pem = base64.b64decode(got["certificateAuthority"]["data"]).decode()
    assert pem.startswith("-----BEGIN CERTIFICATE-----"), (
        f"certificateAuthority.data must decode to a PEM certificate; got {pem[:40]!r}")
    issuer = got["identity"]["oidc"]["issuer"]
    assert issuer.startswith("https://"), f"the OIDC issuer must be an https URL; got {issuer!r}"

    env = ctx.subprocess_env()
    with tempfile.TemporaryDirectory() as tmp:
        kubeconfig = os.path.join(tmp, "config")
        _run(["aws", "eks", "update-kubeconfig", "--name", name, "--region", ctx.region,
              "--kubeconfig", kubeconfig], env)
        version = json.loads(_run(["kubectl", "--kubeconfig", kubeconfig, "get", "--raw",
                                   "/version"], env))
        major, minor = _K8S_VERSION.split(".")
        assert (version["major"], version["minor"].rstrip("+")) == (major, minor), (
            f"the API server must report {_K8S_VERSION}; /version says {version!r}")
        assert version["gitVersion"].startswith(f"v{_K8S_VERSION}."), (
            f"gitVersion {version.get('gitVersion')!r} is not a {_K8S_VERSION} patch release")

        namespaces = _run(["kubectl", "--kubeconfig", kubeconfig, "get", "namespaces", "-o",
                           "name"], env).split()
        want = {"namespace/default", "namespace/kube-node-lease", "namespace/kube-public",
                "namespace/kube-system"}
        assert want <= set(namespaces), f"built-in namespaces {sorted(want)!r}; got {namespaces!r}"

        review = json.loads(_run(["kubectl", "--kubeconfig", kubeconfig, "auth", "whoami", "-o",
                                  "json"], env))
        caller = ctx.client("sts").get_caller_identity()["Arn"]
        extra = review["status"]["userInfo"].get("extra", {})
        assert extra.get("arn") == [caller], (
            f"the cluster must authenticate its creator {caller!r}; whoami reports "
            f"{review['status']['userInfo']!r}")


def _run(cmd: list[str], env: dict) -> str:
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=120)
    if proc.returncode != 0:
        # kubectl IS the data plane here and fails in its own wording, so the marker is what lets
        # a runner tell a missing Kubernetes API from a broken environment.
        raise AssertionError(f"{DATAPLANE_MARKER}: {' '.join(cmd[:4])} exited {proc.returncode}: "
                             f"{proc.stderr[-500:]!r}")
    return proc.stdout


# ===== helpers =====
#: The managed policy an EKS cluster service role needs to create and manage a cluster.
_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
#: The Kubernetes version this check pins the cluster to.
_K8S_VERSION = "1.33"
#: The tag every resource this check creates carries, so a tag search finds any leftover.
_OWNER_TAG = {"sim2real": "1"}
#: Bounded wait for a deleted cluster to stop describing. A cluster deleted while CREATING is gone
#: in ~20 s; an ACTIVE one takes minutes, so the bound is sized for the latter.
_GONE_DEADLINE_S = 900


def _error_code(fn) -> str:
    """The AWS error code fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error code")


def _absent_code(fn) -> str:
    """The error code fn() raises, or "<succeeded>" when it succeeds — for asserting an ABSENCE."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "<succeeded>"


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _trust(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    })


def _role(ctx, *, service: str = "eks.amazonaws.com", policy: bool = True) -> str:
    """A cluster service role of our own: trust for `service`, plus the cluster policy if asked.

    `policy=False` leaves the role without the cluster policy attached. Detach is registered
    after delete so LIFO runs it first.
    """
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ekscc-role-")
    role_tags = [{"Key": k, "Value": v} for k, v in _OWNER_TAG.items()]
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trust(service),
                           Tags=role_tags)["Role"]["Arn"]
    ctx.on_cleanup(lambda: _quiet(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if policy:
        iam.attach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY)
        ctx.on_cleanup(lambda: _quiet(
            lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY),
            "NoSuchEntity"))
    return arn


def _eks_subnets(ctx) -> list[str]:
    """Two of the run's shared-network subnets, in distinct AZs."""
    by_az = ctx.network().subnets
    assert len(by_az) >= 2, f"the run's shared network needs subnets in >= 2 AZs; got {by_az!r}"
    return [by_az[az] for az in sorted(by_az)][:2]


def _cluster(ctx, eks, name: str, role_arn: str, subnets: list[str], **extra) -> dict:
    """create_cluster with the teardown registered BEFORE the create; retries only the new role's
    propagation. Returns the created cluster."""
    ctx.on_cleanup(lambda: _drop_cluster_net(eks, name))
    vpc_config = {"subnetIds": subnets}
    vpc_config.update(extra.pop("vpc_extra", {}))
    version = extra.pop("version", _K8S_VERSION)
    cluster_tags = extra.pop("tags", dict(_OWNER_TAG))
    deadline = time.monotonic() + 120
    while True:
        try:
            return eks.create_cluster(name=name, version=version, roleArn=role_arn,
                                      resourcesVpcConfig=vpc_config, tags=cluster_tags,
                                      **extra)["cluster"]
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if (exc.response["Error"]["Code"] != "InvalidParameterException"
                    or "role" not in msg.lower() or time.monotonic() > deadline):
                raise
            time.sleep(5)


def _drop_cluster(eks, name: str) -> bool:
    """Delete the cluster and wait until it no longer describes. True when it is gone.

    EKS accepts DeleteCluster while the cluster is still CREATING, which is what keeps a
    create-and-inspect check cheap. ResourceInUseException (an update in flight) is retried.
    """
    deadline = time.monotonic() + _GONE_DEADLINE_S
    while True:
        try:
            eks.delete_cluster(name=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return True
            if code == "InvalidParameterException":
                return True  # the name never passed validation, so there is no cluster
            if code != "ResourceInUseException" or time.monotonic() > deadline:
                raise
        time.sleep(2)
    while time.monotonic() < deadline:
        if _absent_code(lambda: eks.describe_cluster(name=name)) == "ResourceNotFoundException":
            return True
        time.sleep(2)
    return False


def _drop_cluster_net(eks, name: str) -> None:
    """The on_cleanup slot for _drop_cluster: raises if the cluster does not disappear."""
    if not _drop_cluster(eks, name):
        raise AssertionError(f"eks cluster {name} still describes {_GONE_DEADLINE_S}s after delete")


def _quiet(fn, not_found: str) -> None:
    """Run one teardown call; only ``not_found`` means it is gone, anything else raises."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != not_found:
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
