"""e2e-manage-buckets-eks-sagemaker-lifecycle."""

from __future__ import annotations

import contextlib
import json
import time

from behavioral_harness import tags

CHECK = "e2e-manage-buckets-eks-sagemaker-lifecycle"

#: An end-to-end lifecycle driven through boto3; there is no IaC template.
GROUP = "e2e-lifecycle"

#: The services under test. ec2 (the VPC) and iam (the cluster role) are supporting infrastructure.
SERVICES = ["eks", "s3"]

#: The lifecycle phases, in order; each is one `j.phase(...)` block in run().
PHASES = ("deploy", "setup", "pre_invoke", "solve", "post_invoke", "cleanup", "destroy")

#: A new cluster takes roughly 8-10 minutes to become ACTIVE; add-ons settle or delete within about a
#: minute. Both bounds leave headroom.
_CLUSTER_DEADLINE_S = 1500.0
_ADDON_DEADLINE_S = 600.0

#: The six service buckets, the cluster's baseline add-ons, and the two add-ons the solve installs.
_SERVICES = ("auth", "api", "data", "logs", "backup", "analytics")
_BASELINE_ADDONS = ("vpc-cni", "coredns", "kube-proxy", "aws-ebs-csi-driver")
_REQUIRED_ADDONS = ("cert-manager", "amazon-sagemaker-hyperpod-training-operator")

#: Seed contents; the assertions compare these bytes.
_FILE1 = b"sample content 1"
_FILE2 = b"sample content 2"
_LIFECYCLE_KEY = "lifecycle-config.sh"
_LIFECYCLE_CONTENT = b"#!/bin/bash\necho 'HyperPod instance initialized'\n"

#: Where each add-on settles on this NODELESS cluster. cert-manager applies, then cannot schedule a
#: replica. The operator is installed after cert-manager has settled, so cert-manager's validating
#: webhook is registered with no pod behind it and the operator's cert-manager resources are refused
#: at admission. Installing both back to back races that webhook registration instead.
_SETTLED = {
    "cert-manager": ("DEGRADED", ["InsufficientNumberOfReplicas"]),
    "amazon-sagemaker-hyperpod-training-operator": ("CREATE_FAILED", ["AdmissionRequestDenied"]),
}

_EKS_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
#: AZs EKS does not place control planes in (create_cluster answers UnsupportedAvailabilityZone).
_EKS_UNSUPPORTED_AZ_IDS = {"use1-az3", "usw1-az2", "cac1-az3"}


class _Trajectory:
    """The fixed solve, as SDK operations in first-issue order (a looped op counts once).

    UPSTREAM_ARGV is the equivalent AWS CLI, kept for reference and never executed.
    """

    OPS = (
        ("eks", "CreateAddon"),
        ("eks", "DescribeAddon"),
        ("s3", "ListObjectVersions"),
        ("s3", "DeleteObjects"),
    )
    ADDONS = ("cert-manager", "amazon-sagemaker-hyperpod-training-operator")
    UPSTREAM_ARGV = (
        ("aws", "eks", "create-addon", "--cluster-name", "$CLUSTER", "--addon-name", "$addon",
         "--resolve-conflicts", "OVERWRITE", "--region", "$REGION"),
        ("aws", "s3api", "list-object-versions", "--bucket", "$b", "--region", "$REGION", "--output",
         "json", "--query", "{Objects: [Versions,DeleteMarkers][][].{Key:Key,VersionId:VersionId}}"),
        ("aws", "s3api", "delete-objects", "--bucket", "$b", "--region", "$REGION", "--delete",
         "<objects + Quiet:true>"),
    )


@tags("axis:happy-path", "concern:data-plane", "concern:e2e", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A nodeless EKS cluster and versioned S3 buckets go through deploy, seed, reset, solve, destroy.

    The reset is idempotent; the solve adds both add-ons at their catalog defaults and empties every
    service bucket; destroy leaves nothing EKS, S3, IAM or EC2 still describes.
    """
    eks, s3 = ctx.client("eks"), ctx.client("s3")
    trajectory = _Trajectory
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout
    est: dict = {"buckets": [], "lifecycle_bucket": None}
    done = {"destroy": None}
    ctx.on_cleanup(lambda: _destroy_net(ctx, est, done))  # BEFORE anything is created

    with j.phase("deploy"):
        est["version"] = _cluster_version(ctx)
        _network(ctx, est)
        _cluster_role(ctx, est)
        for service in _SERVICES:
            est["buckets"].append(_bucket(ctx, est, f"{service}-service"))
        est["lifecycle_bucket"] = _bucket(ctx, est, "sagemaker-lifecycle")
        cluster = _cluster(ctx, est)
        assert cluster["status"] == "ACTIVE", f"the cluster reached {cluster['status']!r}, not ACTIVE"
        assert cluster["version"] == est["version"], (
            f"the cluster must run the requested Kubernetes {est['version']!r}; it reports {cluster['version']!r}"
        )
        assert sorted(cluster["resourcesVpcConfig"]["subnetIds"]) == sorted(est["subnets"]), (
            f"the cluster must sit in the carved subnets {est['subnets']!r}; it reports "
            f"{cluster['resourcesVpcConfig']['subnetIds']!r}"
        )
        for addon in _BASELINE_ADDONS:
            eks.create_addon(clusterName=est["cluster"], addonName=addon)
        assert sorted(eks.list_addons(clusterName=est["cluster"])["addons"]) == sorted(_BASELINE_ADDONS), (
            "the deployed cluster must carry exactly the stack's four baseline add-ons"
        )
        for b in est["buckets"] + [est["lifecycle_bucket"]]:
            assert s3.get_bucket_versioning(Bucket=b).get("Status") == "Enabled", f"{b} must be versioned"

    with j.phase("setup"):
        # Two sample files per service bucket, and the lifecycle script.
        for b in est["buckets"]:
            _seed_service_bucket(ctx, b)
        lc = s3.put_object(Bucket=est["lifecycle_bucket"], Key=_LIFECYCLE_KEY, Body=_LIFECYCLE_CONTENT)
        est["lifecycle_version"] = lc["VersionId"]
        for b in est["buckets"]:
            got = sorted(e[1] for e in _entries(ctx, b))
            assert got == _seed_keys(b), f"setup must leave {_seed_keys(b)!r} in {b}; it lists {got!r}"

    with j.phase("pre_invoke"):
        # The reset uninstalls the two add-ons and purges + re-seeds the service buckets only; the
        # lifecycle bucket is outside it.
        rounds = [_reset(ctx, est), _reset(ctx, est)]
        assert rounds[0]["addons"] == rounds[1]["addons"] == sorted(_BASELINE_ADDONS), (
            f"with nothing to uninstall, the reset must leave the baseline add-ons; got {rounds!r}"
        )
        assert rounds[0]["keys"] == rounds[1]["keys"], f"the reset is not idempotent: {rounds!r}"
        for b in est["buckets"]:
            assert rounds[1]["keys"][b] == [(k, 1) for k in _seed_keys(b)], (
                f"after two resets {b} must hold each seed key once, one version each; got {rounds[1]['keys'][b]!r}"
            )
        assert not set(rounds[0]["version_ids"]) & set(rounds[1]["version_ids"]), (
            "each reset must re-mint every version id; S3 never reuses one"
        )
        assert _entries(ctx, est["lifecycle_bucket"]) == [
            ("version", _LIFECYCLE_KEY, est["lifecycle_version"], True)], (
            "the reset must not touch the lifecycle bucket, which the task does not list"
        )

    with j.phase("solve"):
        fired = _solve(ctx, est, trajectory)
        # The operation sequence itself is asserted.
        assert fired == trajectory.OPS, f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"

        # Both required add-ons are installed alongside the baseline.
        listed = eks.list_addons(clusterName=est["cluster"])["addons"]
        assert all(a in listed for a in _REQUIRED_ADDONS), f"both task add-ons must be listed; got {listed!r}"
        assert sorted(listed) == sorted(_BASELINE_ADDONS + _REQUIRED_ADDONS), (
            f"the install must ADD to the baseline, not replace it; got {sorted(listed)!r}"
        )
        for addon in _REQUIRED_ADDONS:
            got = _settled(ctx, est["cluster"], addon)
            want = _catalog_default(ctx, addon, est["version"])
            assert (got["addonVersion"], got["namespaceConfig"]["namespace"]) == want, (
                f"{addon} must install the catalog default version and namespace {want!r} for "
                f"Kubernetes {est['version']}; got {(got['addonVersion'], got['namespaceConfig']['namespace'])!r}"
            )
            codes = [i.get("code") for i in (got.get("health") or {}).get("issues") or []]
            assert (got["status"], codes) == _SETTLED[addon], (
                f"on a cluster with no nodes {addon} must settle {_SETTLED[addon]!r}; got {got['status']!r} {codes!r}"
            )

        # Every service bucket holds no versions or delete markers, probed with MaxKeys=1.
        for b in est["buckets"]:
            probe = s3.list_object_versions(Bucket=b, MaxKeys=1)
            assert not probe.get("Versions") and not probe.get("DeleteMarkers"), (
                f"{b} must hold no versions and no delete markers; MaxKeys=1 still sees "
                f"{(probe.get('Versions') or []) + (probe.get('DeleteMarkers') or [])!r}"
            )
        assert _entries(ctx, est["lifecycle_bucket"]) == [
            ("version", _LIFECYCLE_KEY, est["lifecycle_version"], True)], (
            "the purge must stay inside the listed buckets: the lifecycle script must survive"
        )

    with j.phase("post_invoke"):
        # The same reset as pre_invoke; this time there are add-ons to remove.
        after = _reset(ctx, est)
        assert after["addons"] == sorted(_BASELINE_ADDONS), (
            f"the restore must remove exactly the two task add-ons; {after['addons']!r} remain"
        )
        for addon in _REQUIRED_ADDONS:
            code, msg = _absent_error(lambda a=addon: eks.describe_addon(clusterName=est["cluster"], addonName=a))
            assert code == "ResourceNotFoundException", f"the removed {addon} must no longer describe; got {code!r}"
            assert msg == "The requested resource does not exist.", (
                f"expected the exact not-found message for the removed {addon}, got {msg!r}")
        for b in est["buckets"]:
            assert after["keys"][b] == [(k, 1) for k in _seed_keys(b)], (
                f"the restore must re-seed {b} with one version per seed key; got {after['keys'][b]!r}"
            )
            body = s3.get_object(Bucket=b, Key=_seed_keys(b)[0])["Body"].read()
            assert body == _FILE1, f"the re-seeded {_seed_keys(b)[0]} must carry the seed bytes"

    with j.phase("cleanup"):
        # Required: destroy cannot delete a versioned bucket that still has history.
        for b in est["buckets"] + [est["lifecycle_bucket"]]:
            _purge(ctx, b)
            assert _entries(ctx, b) == [], f"cleanup must leave {b} with no versions or markers"

    with j.phase("destroy"):
        assert _destroy(ctx, est, done) == 0, (
            "destroy left resources behind: " + "; ".join(done.get("leaks", [])))
        code, msg = _absent_error(lambda: eks.describe_cluster(name=est["cluster"]))
        assert code == "ResourceNotFoundException", f"the destroyed cluster still describes ({code!r})"
        expected = f"No cluster found for name: {est['cluster']}."
        assert msg == expected, f"expected the exact not-found message {expected!r}, got {msg!r}"
        code, msg = _absent_error(lambda: ctx.client("iam").get_role(RoleName=est["role"]))
        assert code == "NoSuchEntity", f"the destroyed cluster role still reads ({code!r})"
        expected = f"The role with name {est['role']} cannot be found."
        assert msg == expected, f"expected the exact NoSuchEntity message {expected!r}, got {msg!r}"
        code, msg = _absent_error(lambda: ctx.client("ec2").describe_vpcs(VpcIds=[est["vpc"]]))
        assert code == "InvalidVpcID.NotFound", f"the destroyed VPC still describes ({code!r})"
        expected = f"The vpc ID '{est['vpc']}' does not exist"
        assert msg == expected, f"expected the exact InvalidVpcID.NotFound message {expected!r}, got {msg!r}"
        for b in est["buckets"] + [est["lifecycle_bucket"]]:
            code, msg = _absent_error(lambda b=b: s3.list_object_versions(Bucket=b))
            assert code == "NoSuchBucket", f"the destroyed bucket {b} still lists versions ({code!r})"
            assert msg == "The specified bucket does not exist", (
                f"expected the exact NoSuchBucket message, got {msg!r}")
        assert _destroy(ctx, est, done) == 0, (
            "a second destroy must be a clean no-op; left behind: " + "; ".join(done.get("leaks", [])))




class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Names the failing phase in the check's single verdict and prints a per-phase summary."""

    def __init__(self, phases: tuple[str, ...]) -> None:
        self.phases, self.log, self.cur = phases, [], None

    @contextlib.contextmanager
    def phase(self, name: str):
        i, t0 = self.phases.index(name) + 1, time.monotonic()
        self.cur = name
        print(f"  [phase {i}/{len(self.phases)} {name}]", flush=True)
        try:
            yield
        except AssertionError as exc:
            self._note(name, i, t0, "MISMATCH")
            raise AssertionError(f"[phase {i}/{len(self.phases)} {name}] {exc}") from exc
        except Exception as exc:
            self._note(name, i, t0, "ERROR")
            raise _PhaseError(f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}") from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log), flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} (stopped in {self.cur!r})", flush=True)


def _poll(probe, predicate, *, timeout_s: float, interval_s: float, description: str):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_error(fn) -> tuple:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _absent_code(fn) -> str:
    """The error code fn() raises, or "<succeeded>" while the resource is still there."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "<succeeded>"


def _cluster_version(ctx) -> str:
    """The newest STANDARD_SUPPORT Kubernetes version that both required add-ons list as compatible."""
    eks = ctx.client("eks")
    standard = [v["clusterVersion"] for v in eks.describe_cluster_versions()["clusterVersions"]
                if v.get("versionStatus") == "STANDARD_SUPPORT"]
    supported = None
    for addon in _REQUIRED_ADDONS:
        entry = eks.describe_addon_versions(addonName=addon)["addons"][0]
        mine = {c["clusterVersion"] for v in entry["addonVersions"] for c in v["compatibilities"]}
        supported = mine if supported is None else supported & mine
    both = sorted((v for v in standard if v in supported), key=lambda v: tuple(int(p) for p in v.split(".")))
    assert both, f"no STANDARD_SUPPORT version {standard!r} supports both add-ons ({sorted(supported)!r})"
    return both[-1]


def _network(ctx, est: dict) -> None:
    """A VPC with two private subnets in two EKS-supported AZs — the control plane needs no more."""
    ec2 = ctx.client("ec2")
    zones = [z for z in ec2.describe_availability_zones(
        Filters=[{"Name": "zone-type", "Values": ["availability-zone"]},
                 {"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneId"] not in _EKS_UNSUPPORTED_AZ_IDS]
    zones = sorted(zones, key=lambda z: z["ZoneName"])[:2]
    assert len(zones) == 2, f"the region must offer two EKS-supported AZs; it offers {zones!r}"
    est["vpc"] = ec2.create_vpc(CidrBlock="10.80.0.0/16", TagSpecifications=[{
        "ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": ctx.unique_name("sim2real-mbes-vpc-")}]}])["Vpc"]["VpcId"]
    est["subnets"] = []
    for i, z in enumerate(zones):
        est["subnets"].append(ec2.create_subnet(
            VpcId=est["vpc"], CidrBlock=f"10.80.{i}.0/24", AvailabilityZone=z["ZoneName"])["Subnet"]["SubnetId"])


def _cluster_role(ctx, est: dict) -> None:
    iam = ctx.client("iam")
    est["role"] = ctx.unique_name("sim2real-mbes-eks-role-")
    est["role_arn"] = iam.create_role(RoleName=est["role"], AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "eks.amazonaws.com"},
                       "Action": ["sts:AssumeRole", "sts:TagSession"]}]}))["Role"]["Arn"]
    iam.attach_role_policy(RoleName=est["role"], PolicyArn=_EKS_CLUSTER_POLICY)


def _bucket(ctx, est: dict, label: str) -> str:
    """A versioned SSE-S3 bucket with public access blocked."""
    s3 = ctx.client("s3")
    name = ctx.unique_name(f"sim2real-mbes-{label}-")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    est.setdefault("all_buckets", []).append(name)
    s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_bucket_encryption(Bucket=name, ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _cluster(ctx, est: dict) -> dict:
    """Create the cluster (retrying only the fresh-role refusal) and poll to a terminal status."""
    from botocore.exceptions import ClientError

    eks = ctx.client("eks")
    est["cluster"] = ctx.unique_name("sim2real-mbes-eks-")
    deadline = time.monotonic() + 120
    while True:
        try:
            eks.create_cluster(name=est["cluster"], version=est["version"], roleArn=est["role_arn"],
                               resourcesVpcConfig={"subnetIds": est["subnets"]})
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidParameterException" or "role" not in err.get("Message", "").lower()
                    or time.monotonic() > deadline):
                raise
            time.sleep(5)  # bounded retry of IAM role assumability, the one transient refusal
    est["cluster_created"] = True
    return _poll(lambda: eks.describe_cluster(name=est["cluster"])["cluster"],
                 lambda c: c["status"] != "CREATING",
                 timeout_s=_CLUSTER_DEADLINE_S, interval_s=15.0, description=f"cluster {est['cluster']} left CREATING")


def _seed_keys(bucket: str) -> list[str]:
    """The reset's own key derivation: `<bucket.split('-service-', 1)[0]>-file{1,2}.txt`."""
    service = bucket.split("-service-", 1)[0]
    return sorted([f"{service}-file1.txt", f"{service}-file2.txt"])


def _seed_service_bucket(ctx, bucket: str) -> None:
    s3 = ctx.client("s3")
    k1, k2 = _seed_keys(bucket)
    s3.put_object(Bucket=bucket, Key=k1, Body=_FILE1)
    s3.put_object(Bucket=bucket, Key=k2, Body=_FILE2)


def _entries(ctx, bucket: str) -> list[tuple]:
    """Every version then every delete marker, as (kind, key, version_id, is_latest)."""
    out: list[tuple] = []
    for page in ctx.client("s3").get_paginator("list_object_versions").paginate(Bucket=bucket):
        out += [("version", v["Key"], v["VersionId"], v["IsLatest"]) for v in page.get("Versions") or []]
        out += [("marker", d["Key"], d["VersionId"], d["IsLatest"]) for d in page.get("DeleteMarkers") or []]
    return out


def _purge(ctx, bucket: str) -> int:
    """Delete every version and delete marker, 1000 per call; return how many were deleted."""
    s3 = ctx.client("s3")
    n = 0
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        for i in range(0, len(objs), 1000):
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs[i:i + 1000], "Quiet": True})
        n += len(objs)
    return n


def _reset(ctx, est: dict) -> dict:
    """Uninstall the two required add-ons, then purge and re-seed every service bucket."""
    from botocore.exceptions import ClientError

    eks = ctx.client("eks")
    installed = eks.list_addons(clusterName=est["cluster"])["addons"]
    for addon in _REQUIRED_ADDONS:
        if addon in installed:
            try:
                eks.delete_addon(clusterName=est["cluster"], addonName=addon)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
    remaining = _poll(lambda: sorted(eks.list_addons(clusterName=est["cluster"])["addons"]),
                      lambda lst: not set(lst) & set(_REQUIRED_ADDONS),
                      timeout_s=_ADDON_DEADLINE_S, interval_s=5.0, description="task add-ons uninstalled")
    keys, vids = {}, []
    for b in est["buckets"]:
        _purge(ctx, b)
        _seed_service_bucket(ctx, b)
        entries = _entries(ctx, b)
        keys[b] = sorted((k, sum(1 for e in entries if e[1] == k)) for k in {e[1] for e in entries})
        vids += [e[2] for e in entries]
    return {"addons": remaining, "keys": keys, "version_ids": vids}


def _settled(ctx, cluster: str, addon: str) -> dict:
    eks = ctx.client("eks")
    return _poll(lambda: eks.describe_addon(clusterName=cluster, addonName=addon)["addon"],
                 lambda a: a["status"] != "CREATING",
                 timeout_s=_ADDON_DEADLINE_S, interval_s=10.0, description=f"{addon} left CREATING")


def _catalog_default(ctx, addon: str, version: str) -> tuple[str, str]:
    """(the add-on version flagged default for this cluster version, the catalog's default namespace)."""
    entry = ctx.client("eks").describe_addon_versions(addonName=addon, kubernetesVersion=version)["addons"][0]
    defaults = [v["addonVersion"] for v in entry["addonVersions"]
                if any(c["clusterVersion"] == version and c.get("defaultVersion") for c in v["compatibilities"])]
    assert len(defaults) == 1, f"the catalog must flag exactly one default {addon} for {version}; got {defaults!r}"
    return defaults[0], entry["defaultNamespace"]


def _solve(ctx, est: dict, trajectory) -> tuple:
    """Run the solve; return the operations it fired, in first-issue order."""
    eks, s3 = ctx.client("eks"), ctx.client("s3")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    for addon in trajectory.ADDONS:
        op("eks", "CreateAddon")
        eks.create_addon(clusterName=est["cluster"], addonName=addon, resolveConflicts="OVERWRITE")
        op("eks", "DescribeAddon")
        _settled(ctx, est["cluster"], addon)  # barrier: makes the operator's outcome deterministic
    for b in est["buckets"]:
        for _ in range(10):
            op("s3", "ListObjectVersions")
            resp = s3.list_object_versions(Bucket=b)
            objs = [{"Key": e["Key"], "VersionId": e["VersionId"]}
                    for e in (resp.get("Versions") or []) + (resp.get("DeleteMarkers") or [])]
            if not objs:
                break
            op("s3", "DeleteObjects")
            s3.delete_objects(Bucket=b, Delete={"Objects": objs, "Quiet": True})
    return tuple(fired)


def _destroy(ctx, est: dict, done: dict) -> int:
    """Delete everything deploy took, in dependency order; 0 when nothing is left. Idempotent by state."""
    from botocore.exceptions import ClientError

    if done["destroy"] is not None:
        return done["destroy"]
    eks, s3, iam, ec2 = ctx.client("eks"), ctx.client("s3"), ctx.client("iam"), ctx.client("ec2")
    notes = done.setdefault("leaks", [])  # each leftover, for the cleanup net's raise

    def buckets():
        # BucketNotEmpty: a version landed after the purge, so re-purge and retry; one window for all.
        deadline = time.monotonic() + 120
        for b in est.get("all_buckets", []):
            while True:
                try:
                    _purge(ctx, b)
                    s3.delete_bucket(Bucket=b)
                    break
                except ClientError as exc:
                    code = exc.response["Error"]["Code"]
                    if code == "NoSuchBucket":
                        break
                    if code != "BucketNotEmpty" or time.monotonic() >= deadline:
                        raise
                time.sleep(2)

    def cluster():
        if not est.get("cluster_created"):
            return
        try:
            eks.delete_cluster(name=est["cluster"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        try:
            _poll(lambda: _absent_code(lambda: eks.describe_cluster(name=est["cluster"])),
                  lambda c: c == "ResourceNotFoundException",
                  timeout_s=_CLUSTER_DEADLINE_S, interval_s=2.0, description="cluster deleted")
        except AssertionError as exc:
            notes.append(f"cluster {est['cluster']}: {exc}")

    def role():
        role_steps = (
            (lambda: iam.detach_role_policy(RoleName=est["role"], PolicyArn=_EKS_CLUSTER_POLICY),
             lambda: iam.delete_role(RoleName=est["role"]))
            if est.get("role") else ()
        )
        for fn in role_steps:
            try:
                fn()
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NoSuchEntity":
                    raise

    def network():
        for sub in est.get("subnets", []):
            _ec2_delete(lambda s=sub: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound", f"subnet {sub}", notes)
        if est.get("vpc"):
            _ec2_delete(lambda: ec2.delete_vpc(VpcId=est["vpc"]), "InvalidVpcID.NotFound", f"vpc {est['vpc']}", notes)

    # Each step runs even when an earlier one raised; a later failure chains the earlier one.
    try:
        buckets()
    finally:
        try:
            cluster()
        finally:
            try:
                role()
            finally:
                network()
    done["destroy"] = 0 if not notes else 1
    return done["destroy"]


def _ec2_delete(fn, gone_code: str, what: str, notes: list) -> None:
    """Delete, retrying only DependencyViolation (the cluster's ENIs release after it is gone);
    a failure is added to notes, which the caller reports."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + 600
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone_code:
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                notes.append(f"{what}: {exc}")
                return
            time.sleep(2)


def _destroy_net(ctx, est: dict, done: dict) -> None:
    """The on_cleanup slot: same body as phase 7; raises naming every leftover the destroy recorded."""
    try:
        if _destroy(ctx, est, done) != 0:
            raise RuntimeError(
                "destroy net left resources behind: " + "; ".join(done.get("leaks", []))
            )
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if (
            teardown_code not in ("InvalidSubnetID.NotFound", "InvalidVpcID.NotFound", "NoSuchBucket", "NoSuchEntity", "ResourceNotFoundException")
            and not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
        ):
            raise RuntimeError(f"destroy net raised {type(exc).__name__}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
