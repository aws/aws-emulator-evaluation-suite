"""create-cluster-with-a-request-tag-outside-the-condition-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-with-a-request-tag-outside-the-condition-rejected"
GROUP = "authorization"
SERVICES = ["ecs", "iam"]

_INLINE = "tag-gate"
_KEY = "costcentre"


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


def _denied(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` raises; an accepted call raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _retry_denied(fn, label: str):
    """Repeat ``fn`` while a policy IAM just stored still answers AccessDeniedException."""
    pause = 2.0
    for n in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or n == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.7, 15.0)
    raise AssertionError(f"{label} stayed denied")


def _gate(values: list, cluster_glob: str) -> str:
    """Allow cluster creation, with its tags, only when the request tags the key with ``values``."""
    when = {"StringEquals": {f"aws:RequestTag/{_KEY}": values}}
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["ecs:CreateCluster", "ecs:TagResource"],
         "Resource": cluster_glob, "Condition": when},
        {"Effect": "Allow", "Action": "ecs:DescribeClusters", "Resource": cluster_glob},
    ]})


def _status_of(ecs, name: str) -> str:
    got = ecs.describe_clusters(clusters=[name])
    if got["clusters"]:
        return got["clusters"][0]["status"]
    reasons = [f["reason"] for f in got["failures"]]
    assert reasons == ["MISSING"], f"DescribeClusters for {name!r} reported failures {reasons!r}"
    return "MISSING"


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A grant conditioned on aws:RequestTag admits CreateCluster carrying the allowed tag value and
    refuses the same request with another value, creating nothing, until the condition lists it.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/supported-iam-actions-tagging.html
    """
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    allowed = ctx.unique_name("sim2real-xsvc-tagok-")
    refused = ctx.unique_name("sim2real-xsvc-tagno-")
    role = ctx.unique_name("sim2real-xsvc-taggate-")
    session = ctx.unique_name("taggate-")
    clusters = f"arn:aws:ecs:{ctx.region}:{ctx.account}:cluster/sim2real-xsvc-*"

    trust = json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sts:AssumeRole",
         "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]})
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=_INLINE, PolicyDocument=_gate(["ledger"], clusters))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_INLINE), "NoSuchEntity"
    ))
    for name in (allowed, refused):
        ctx.on_cleanup(_teardown(lambda n=name: ecs.delete_cluster(cluster=n),
                                 "ClusterNotFoundException"))

    creds = None
    for n in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or n == 9:
                raise
            time.sleep(min(2.0 * 1.7 ** n, 15.0))
    gated = ctx.client("ecs", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    def tagged(value: str) -> list:
        return [{"key": _KEY, "value": value}, {"key": "sim2real", "value": CHECK}]

    _retry_denied(lambda: gated.describe_clusters(clusters=[allowed]), "DescribeClusters")
    first = _retry_denied(lambda: gated.create_cluster(clusterName=allowed, tags=tagged("ledger")),
                          "CreateCluster with the allowed tag")["cluster"]
    assert {"key": _KEY, "value": "ledger"} in first["tags"], f"created cluster tags {first['tags']!r}"

    code, message = _denied(lambda: gated.create_cluster(clusterName=refused, tags=tagged("payroll")))
    assert code == "AccessDeniedException", (
        f"CreateCluster with a tag value outside the condition answered code {code!r}"
    )
    assert (message.startswith("User: arn:aws:sts::")
            and " is not authorized to perform: ecs:CreateCluster on resource: arn:aws:ecs:" in message
            and message.endswith(" because no identity-based policy allows the ecs:CreateCluster action")), (
        f"CreateCluster with a tag value outside the condition answered message {message!r}"
    )
    assert _status_of(ecs, refused) == "MISSING", "the refused CreateCluster still made the cluster"

    iam.put_role_policy(RoleName=role, PolicyName=_INLINE,
                        PolicyDocument=_gate(["ledger", "payroll"], clusters))
    second = _retry_denied(lambda: gated.create_cluster(clusterName=refused, tags=tagged("payroll")),
                           "CreateCluster once the condition lists the value")["cluster"]
    assert second["clusterName"] == refused, f"the admitted cluster came back {second['clusterName']!r}"
    stored = ecs.describe_clusters(clusters=[refused], include=["TAGS"])["clusters"]
    assert [c["status"] for c in stored] == ["ACTIVE"], f"the admitted cluster reads {stored!r}"
    assert {"key": _KEY, "value": "payroll"} in stored[0]["tags"], (
        f"the admitted cluster's stored tags are {stored[0]['tags']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
