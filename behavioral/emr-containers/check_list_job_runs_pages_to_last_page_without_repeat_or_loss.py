"""list-job-runs-pages-to-last-page-without-repeat-or-loss."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-job-runs-pages-to-last-page-without-repeat-or-loss"
GROUP = "data-plane"
SERVICES = ["emr-containers"]

CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
RELEASE = "emr-6.15.0-latest"
SCRIPT = "local:///usr/lib/spark/examples/src/main/python/pi.py"
RUNS = 3
PAGE_SIZES = (1, 2)


def _ignore(codes, call):
    """Run ``call``; a ClientError with one of ``codes`` means already gone, anything else raises."""
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    return time.monotonic() + max(30.0, min(cap_s, left - 60.0))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data",
      "depends:aws-managed-policy:AmazonEKSClusterPolicy")
def run(ctx) -> None:
    """Following each nextToken ListJobRuns issues reaches a last page with no nextToken, every
    page holds at most maxResults runs, and each submitted run is listed exactly once.

    Reference: https://docs.aws.amazon.com/emr-on-eks/latest/APIReference/API_ListJobRuns.html
    """
    emrc = ctx.client("emr-containers")
    job_role = _job_role(ctx)
    eks_name = _empty_eks_cluster(ctx)
    vc_id = _virtual_cluster(ctx, emrc, eks_name)

    submitted = set()
    for i in range(RUNS):
        rid = emrc.start_job_run(
            virtualClusterId=vc_id,
            name=ctx.unique_name(f"sim2real-page{i}-"),
            clientToken=ctx.unique_name("tok-"),
            executionRoleArn=job_role,
            releaseLabel=RELEASE,
            jobDriver={"sparkSubmitJobDriver": {"entryPoint": SCRIPT}},
            tags={"sim2real": CHECK},
        )["id"]
        ctx.on_cleanup(lambda r=rid: _end_run(ctx, emrc, vc_id, r))
        assert re.fullmatch(r"[0-9a-z]{1,64}", rid), (
            f"StartJobRun answered an id of length {len(rid)} that is not lower-case alphanumeric"
        )
        submitted.add(rid)
    assert len(submitted) == RUNS, f"{RUNS} submissions yielded {len(submitted)} distinct ids"

    for size in PAGE_SIZES:
        walk = _walk_until_complete(ctx, emrc, vc_id, size, submitted)
        ids = [rid for page in walk for rid in page]
        assert all(len(page) <= size for page in walk), (
            f"maxResults={size} produced pages of sizes {[len(p) for p in walk]!r}"
        )
        assert len(ids) == len(set(ids)), (
            f"maxResults={size}: a run was listed on more than one page; "
            f"{len(ids)} entries, {len(set(ids))} distinct"
        )
        assert set(ids) == submitted, (
            f"maxResults={size}: the pages listed {len(set(ids) & submitted)} of the "
            f"{RUNS} submitted runs and {len(set(ids) - submitted)} others"
        )


def _walk(ctx, emrc, vc_id, size):
    """Every page of one traversal at ``size``, in order, ending at the page with no nextToken."""
    pages, token = [], None
    stop = _deadline(ctx, 300)
    while True:
        query = {"virtualClusterId": vc_id, "maxResults": size}
        if token:
            query["nextToken"] = token
        answer = emrc.list_job_runs(**query)
        pages.append([j["id"] for j in answer["jobRuns"]])
        token = answer.get("nextToken")
        if not token:
            return pages
        assert time.monotonic() < stop, (
            f"maxResults={size}: still issuing a nextToken after {len(pages)} pages"
        )


def _walk_until_complete(ctx, emrc, vc_id, size, wanted):
    """Repeat whole traversals until one lists every ``wanted`` run; a new run may list late."""
    stop = _deadline(ctx, 180)
    while True:
        pages = _walk(ctx, emrc, vc_id, size)
        listed = {rid for page in pages for rid in page}
        if wanted <= listed:
            return pages
        assert time.monotonic() < stop, (
            f"maxResults={size}: {len(wanted - listed)} submitted run(s) never appeared"
        )
        time.sleep(2)


def _job_role(ctx) -> str:
    """A role EMR on EKS may assume for the job runs; the runs never start, so it holds no policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-emrjob-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "emr-containers.amazonaws.com"}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _ignore(("NoSuchEntity",), lambda: iam.delete_role(RoleName=name)))
    return arn


def _empty_eks_cluster(ctx) -> str:
    """An ACTIVE EKS cluster with no nodes, so the job runs it hosts stay queued."""
    iam = ctx.client("iam")
    eks = ctx.client("eks")
    net = ctx.network()
    subnets = net.subnet_ids[:2]
    assert len(subnets) == 2, f"EKS needs subnets in two zones; the network has {len(subnets)}"

    role = ctx.unique_name("sim2real-emreks-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "eks.amazonaws.com"}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _ignore(("NoSuchEntity",), lambda: iam.delete_role(RoleName=role)))
    iam.attach_role_policy(RoleName=role, PolicyArn=CLUSTER_POLICY)
    ctx.on_cleanup(lambda: _ignore(("NoSuchEntity",), lambda: iam.detach_role_policy(
        RoleName=role, PolicyArn=CLUSTER_POLICY)))

    name = ctx.unique_name("sim2real-emrpg-")
    for attempt in range(8):
        try:
            eks.create_cluster(
                name=name, roleArn=role_arn,
                resourcesVpcConfig={"subnetIds": subnets, "endpointPublicAccess": True,
                                    "endpointPrivateAccess": False},
                accessConfig={"authenticationMode": "API_AND_CONFIG_MAP"},
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # EKS refuses a role it cannot assume yet; a new role takes a few seconds to reach it.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 7:
                raise
            time.sleep(2 ** attempt)
    ctx.on_cleanup(lambda: _remove_eks_cluster(ctx, eks, name))

    stop, delay = _deadline(ctx, 1200), 2.0
    while True:
        status = eks.describe_cluster(name=name)["cluster"]["status"]
        if status == "ACTIVE":
            return name
        assert status == "CREATING", f"the EKS cluster reached {status!r} instead of ACTIVE"
        assert time.monotonic() < stop, "the EKS cluster was not ACTIVE before its deadline"
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)


def _remove_eks_cluster(ctx, eks, name) -> None:
    try:
        eks.delete_cluster(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    stop, delay = _deadline(ctx, 900), 2.0
    while True:
        try:
            eks.describe_cluster(name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError("the EKS cluster was still deleting at its deadline")
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)


def _virtual_cluster(ctx, emrc, eks_name) -> str:
    """Register the cluster's default namespace; EMR answers 'not reachable' until it connects."""
    pending = ("connection is currently being updated", "Required resource default not found")
    stop = _deadline(ctx, 480)
    while True:
        try:
            vc_id = emrc.create_virtual_cluster(
                name=ctx.unique_name("sim2real-pgvc-"),
                clientToken=ctx.unique_name("tok-"),
                containerProvider={"type": "EKS", "id": eks_name,
                                   "info": {"eksInfo": {"namespace": "default"}}},
                tags={"sim2real": CHECK},
            )["id"]
            break
        except ClientError as exc:
            said = exc.response["Error"].get("Message", "")
            if not any(p in said for p in pending) or time.monotonic() > stop:
                raise
            time.sleep(2)
    ctx.on_cleanup(lambda: _remove_virtual_cluster(ctx, emrc, vc_id))
    assert re.fullmatch(r"[0-9a-z]{1,64}", vc_id), (
        f"CreateVirtualCluster answered an id of length {len(vc_id)} outside its pattern"
    )
    return vc_id


def _remove_virtual_cluster(ctx, emrc, vc_id) -> None:
    """Delete once the runs have ended; a refused delete is resent with backoff, at most 6 times."""
    stop = _deadline(ctx, 600)
    sent, attempts, wait_until = False, 0, 0.0
    while True:
        try:
            state = emrc.describe_virtual_cluster(id=vc_id)["virtualCluster"]["state"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if state == "TERMINATED":
            return
        if not sent and attempts < 6 and time.monotonic() >= wait_until:
            attempts += 1
            wait_until = time.monotonic() + 2 ** attempts
            try:
                emrc.delete_virtual_cluster(id=vc_id)
                sent = True
            except ClientError as exc:
                # The delete is refused while a job run is still winding down.
                if exc.response["Error"]["Code"] != "ValidationException":
                    raise
        if time.monotonic() > stop:
            raise AssertionError(f"the virtual cluster was {state!r} at its delete deadline")
        time.sleep(2)


def _end_run(ctx, emrc, vc_id, rid) -> None:
    """Cancel a run that has not ended and wait for its terminal state."""
    final = ("CANCELLED", "FAILED", "COMPLETED")
    stop = _deadline(ctx, 300)
    sent, attempts, wait_until = False, 0, 0.0
    while True:
        state = emrc.describe_job_run(id=rid, virtualClusterId=vc_id)["jobRun"]["state"]
        if state in final:
            return
        if (not sent and state != "CANCEL_PENDING" and attempts < 6
                and time.monotonic() >= wait_until):
            attempts += 1
            wait_until = time.monotonic() + 2 ** attempts
            try:
                emrc.cancel_job_run(id=rid, virtualClusterId=vc_id)
                sent = True
            except ClientError as exc:
                # A run moving between states refuses the cancel until it settles.
                if exc.response["Error"]["Code"] != "ValidationException":
                    raise
        if time.monotonic() > stop:
            raise AssertionError(f"the job run was {state!r} at its cancel deadline")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
