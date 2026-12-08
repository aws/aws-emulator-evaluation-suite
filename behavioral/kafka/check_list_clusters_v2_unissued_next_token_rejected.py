"""list-clusters-v2-unissued-next-token-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-clusters-v2-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["kafka"]

_ARN = re.compile(r"^arn:aws[a-z-]*:kafka:[a-z0-9-]+:\d{12}:cluster/[A-Za-z0-9-]+/[A-Za-z0-9-]+$")


def _error(fn):
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _make(ctx, msk, name: str) -> str:
    """A serverless cluster with IAM client auth in the run's network; its ARN."""
    net = ctx.network()
    zones = net.availability_zones
    assert len(zones) >= 2, f"the network spans {len(zones)} zone(s); a serverless cluster needs 2"
    resp = msk.create_cluster_v2(
        ClusterName=name,
        Serverless={
            "VpcConfigs": [{
                "SubnetIds": [net.subnets[z] for z in zones[:2]],
                "SecurityGroupIds": [net.security_group_id],
            }],
            "ClientAuthentication": {"Sasl": {"Iam": {"Enabled": True}}},
        },
        Tags={"sim2real": CHECK},
    )
    arn = resp["ClusterArn"]
    ctx.on_cleanup(lambda a=arn: _remove(msk, a))
    assert _ARN.match(arn), f"CreateClusterV2 returned a ClusterArn of unexpected shape: {arn!r}"
    return arn


def _remove(msk, arn: str, budget_s: float = 2400.0) -> None:
    """Wait out CREATING (DeleteCluster refuses it), delete once, then wait until not found."""
    end = time.monotonic() + budget_s
    sent = False
    while True:
        try:
            state = msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if state == "DELETING":
            sent = True
        elif not sent and state in ("ACTIVE", "FAILED"):
            msk.delete_cluster(ClusterArn=arn)
            sent = True
        if time.monotonic() > end:
            raise AssertionError(f"cluster still {state} after {budget_s:.0f}s of teardown")
        time.sleep(15)  # poll-interval: creation and deletion take minutes; keeps the call count low


def _first_page(ctx, msk, prefix: str, own: set) -> dict:
    """The MaxResults=1 first page once both own clusters are listed under the name filter."""
    left = ctx.time_left()
    end = time.monotonic() + (300.0 if left is None else max(30.0, min(300.0, left - 60.0)))
    while True:
        full = msk.list_clusters_v2(ClusterNameFilter=prefix)["ClusterInfoList"]
        if {c["ClusterArn"] for c in full} == own:
            return msk.list_clusters_v2(ClusterNameFilter=prefix, MaxResults=1)
        if time.monotonic() > end:
            raise AssertionError(f"the name filter listed {len(full)} cluster(s), never the 2 created")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListClustersV2 refuses a NextToken it never issued, while the token it did issue still
    resumes the listing at the second cluster, so a continuation is bound to the issued value."""
    msk = ctx.client("kafka")
    prefix = ctx.unique_name("sim2real-tk")
    own = {_make(ctx, msk, f"{prefix}-a"), _make(ctx, msk, f"{prefix}-b")}

    first = _first_page(ctx, msk, prefix, own)
    assert len(first["ClusterInfoList"]) == 1, f"first page held {len(first['ClusterInfoList'])}"
    token = first.get("NextToken")
    assert isinstance(token, str) and token, f"two clusters at MaxResults=1 gave no NextToken: {token!r}"
    seen = first["ClusterInfoList"][0]["ClusterArn"]

    forged = "sim2real" + token[::-1]
    assert forged != token
    code, message = _error(
        lambda: msk.list_clusters_v2(ClusterNameFilter=prefix, MaxResults=1, NextToken=forged)
    )
    assert (code, message) == ("BadRequestException", "One or more of the parameters are not valid."), (
        f"an unissued NextToken gave {code!r}: {message!r}"
    )

    second = msk.list_clusters_v2(ClusterNameFilter=prefix, MaxResults=1, NextToken=token)
    rest = [c["ClusterArn"] for c in second["ClusterInfoList"]]
    assert rest == list(own - {seen}), (
        f"the issued token resumed at {len(rest)} cluster(s), not the one the first page left out"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
