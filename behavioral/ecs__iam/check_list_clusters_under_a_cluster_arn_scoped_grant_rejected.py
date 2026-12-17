"""list-clusters-under-a-cluster-arn-scoped-grant-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-clusters-under-a-cluster-arn-scoped-grant-rejected"
GROUP = "authorization"
SERVICES = ["ecs", "iam"]

_POLICY = "cluster-scope"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _until_allowed(fn, what: str):
    """Call ``fn`` until IAM stops answering AccessDeniedException for a just-written policy."""
    delay = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.6, 15.0)
    raise AssertionError(f"{what} never became allowed")


def _document(statements: list) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _cluster_status(ecs, name: str) -> str:
    """The status DescribeClusters reports for ``name``, or MISSING when it lists a failure."""
    got = ecs.describe_clusters(clusters=[name])
    if got["clusters"]:
        return got["clusters"][0]["status"]
    reasons = [f["reason"] for f in got["failures"]]
    assert reasons == ["MISSING"], f"DescribeClusters for {name!r} reported failures {reasons!r}"
    return "MISSING"


def _all_cluster_arns(ecs) -> set:
    return {a for page in ecs.get_paginator("list_clusters").paginate() for a in page["clusterArns"]}


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A grant scoped to one cluster ARN admits CreateCluster of that name only, and refuses
    ListClusters, which takes no resource, until a statement grants it on "*".

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/security_iam_id-based-policy-examples.html
    """
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    granted = ctx.unique_name("sim2real-xsvc-grant-")
    other = ctx.unique_name("sim2real-xsvc-other-")
    role = ctx.unique_name("sim2real-xsvc-scope-")
    session = ctx.unique_name("scope-")
    prefix = f"arn:aws:ecs:{ctx.region}:{ctx.account}:cluster/"
    granted_arn, other_arn = prefix + granted, prefix + other

    trust = _document([{"Effect": "Allow", "Action": "sts:AssumeRole",
                        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}])
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    scoped = {"Effect": "Allow", "Resource": granted_arn,
              "Action": ["ecs:CreateCluster", "ecs:DescribeClusters", "ecs:ListClusters",
                         "ecs:TagResource"]}
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=_document([scoped]))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY), "NoSuchEntity"
    ))

    # Every cluster this check may create is deleted with the caller's own credentials.
    for name in (granted, other):
        ctx.on_cleanup(_teardown(lambda n=name: ecs.delete_cluster(cluster=n),
                                 "ClusterNotFoundException"))

    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]
    creds = None
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2.0 * 1.6 ** attempt, 15.0))
    scoped_ecs = ctx.client("ecs", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    # Positive control on the same session: the scoped grant is live for its own cluster ARN.
    described = _until_allowed(lambda: scoped_ecs.describe_clusters(clusters=[granted]),
                               "DescribeClusters on the granted cluster")
    assert [f["reason"] for f in described["failures"]] == ["MISSING"], (
        f"DescribeClusters of a cluster not yet created answered {described!r}"
    )
    made = _until_allowed(
        lambda: scoped_ecs.create_cluster(clusterName=granted,
                                          tags=[{"key": "sim2real", "value": CHECK}]),
        "CreateCluster of the granted name",
    )["cluster"]
    assert made["clusterArn"] == granted_arn, (
        f"CreateCluster under the scoped grant made {made['clusterArn']!r}, expected {granted_arn!r}"
    )

    code, message = _refusal(lambda: scoped_ecs.create_cluster(
        clusterName=other, tags=[{"key": "sim2real", "value": CHECK}]))
    assert code == "AccessDeniedException", (
        f"CreateCluster of a name outside the grant answered code {code!r}"
    )
    assert (message.startswith("User: arn:aws:sts::")
            and " is not authorized to perform: ecs:CreateCluster on resource: arn:aws:ecs:" in message
            and message.endswith(" because no identity-based policy allows the ecs:CreateCluster action")), (
        f"CreateCluster of a name outside the grant answered message {message!r}"
    )
    assert _cluster_status(ecs, other) == "MISSING", "the refused CreateCluster still made a cluster"

    code, message = _refusal(lambda: scoped_ecs.list_clusters())
    assert code == "AccessDeniedException", (
        f"ListClusters under a cluster-ARN grant answered code {code!r}"
    )
    assert (message.startswith("User: arn:aws:sts::")
            and message.endswith(" is not authorized to perform: ecs:ListClusters on resource: * "
                                 "because no identity-based policy allows the ecs:ListClusters action")), (
        f"ListClusters under a cluster-ARN grant answered message {message!r}"
    )

    # Restore: grant ListClusters on "*" and CreateCluster on the second name; both now pass.
    widened = [scoped,
               {"Effect": "Allow", "Action": "ecs:ListClusters", "Resource": "*"},
               {"Effect": "Allow", "Action": ["ecs:CreateCluster", "ecs:TagResource"],
                "Resource": other_arn}]
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=_document(widened))
    listed = _until_allowed(lambda: _all_cluster_arns(scoped_ecs), "ListClusters on *")
    assert granted_arn in listed, "ListClusters under the widened grant omits the granted cluster"
    second = _until_allowed(
        lambda: scoped_ecs.create_cluster(clusterName=other,
                                          tags=[{"key": "sim2real", "value": CHECK}]),
        "CreateCluster of the second name",
    )["cluster"]
    assert second["clusterArn"] == other_arn, f"the second cluster came back as {second['clusterArn']!r}"
    assert _cluster_status(ecs, other) == "ACTIVE", "the second cluster is not ACTIVE to its owner"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
