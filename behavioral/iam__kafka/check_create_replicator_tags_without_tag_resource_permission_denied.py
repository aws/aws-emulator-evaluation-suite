"""create-replicator-tags-without-tag-resource-permission-denied."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-replicator-tags-without-tag-resource-permission-denied"
GROUP = "authorization"
SERVICES = ["iam", "kafka"]

_TAG = {"Key": "sim2real", "Value": "create-replicator-tag-permission"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected CreateReplicator to be refused, but it returned {result!r}")


def _make_role(ctx, iam, prefix, trust, policy):
    """A role with ``trust`` and one inline ``policy``; its delete is registered at once."""
    name = ctx.unique_name(prefix)[:64]
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[_TAG],
    )["Role"]["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), f"unexpected role ARN {arn!r}"
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="inline"), "NoSuchEntity")
    )
    return name, arn


def _past_propagation(probe):
    """``probe()``'s (code, message), retried while a just-created role's policy or a fresh
    session's token is not yet recognized; IAM and STS report no moment at which either is."""
    warming = {"AccessDeniedException", "UnrecognizedClientException"}
    for attempt in range(10):
        got = probe()
        if got[0] not in warming or attempt == 9:
            return got
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _assume(ctx, role_arn, session):
    """Credentials of ``role_arn``; a just-created role is retried while IAM propagates it."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            return {
                "aws_access_key_id": c["AccessKeyId"],
                "aws_secret_access_key": c["SecretAccessKey"],
                "aws_session_token": c["SessionToken"],
            }
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _replicators_named(kafka, name):
    """ARNs of replicators called exactly ``name``, across every page."""
    arns, token = [], None
    while True:
        kw = {"ReplicatorNameFilter": name}
        if token:
            kw["NextToken"] = token
        page = kafka.list_replicators(**kw)
        arns += [r["ReplicatorArn"] for r in page.get("Replicators", []) if r["ReplicatorName"] == name]
        token = page.get("NextToken")
        if not token:
            return arns


def _delete_named_replicator(kafka, name):
    """Delete any replicator a wrongly accepted request made, and wait until it is gone."""
    for arn in _replicators_named(kafka, name):
        try:
            kafka.delete_replicator(ReplicatorArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
        deadline = time.monotonic() + 900
        while True:
            try:
                kafka.describe_replicator(ReplicatorArn=arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "NotFoundException":
                    break
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"replicator {name!r} still present 900 s after its delete")
            time.sleep(15)  # poll-interval: replicator deletion takes minutes


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateReplicator with tags needs kafka:TagResource: a caller without it is refused only
    when the request carries tags, and a twin caller that also holds it passes authorization.

    Reference: https://docs.aws.amazon.com/msk/latest/developerguide/msk-replicator-create-iam-perms.html
    """
    iam = ctx.client("iam")
    region, account = ctx.region, ctx.account
    subnets = ctx.network().subnet_ids[:2]
    assert len(subnets) == 2, f"expected two subnets in the run's network, got {subnets!r}"

    _, exec_role_arn = _make_role(
        ctx,
        iam,
        "sim2real-xsvc-repl-exec-",
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Principal": {"Service": "kafka.amazonaws.com"}, "Action": "sts:AssumeRole"}
            ],
        },
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "kafka-cluster:Connect", "Resource": "*"}],
        },
    )
    partition = exec_role_arn.split(":")[1]
    replicators = f"arn:{partition}:kafka:{region}:{account}:replicator/*"

    base_statements = [
        {
            "Effect": "Allow",
            "Action": ["kafka:CreateReplicator"],
            "Resource": replicators,
        },
        {"Effect": "Allow", "Action": ["kafka:DescribeClusterV2", "kafka:GetBootstrapBrokers"], "Resource": "*"},
        {
            "Effect": "Allow",
            "Action": "iam:PassRole",
            "Resource": exec_role_arn,
            "Condition": {"StringEquals": {"iam:PassedToService": "kafka.amazonaws.com"}},
        },
    ]
    caller_trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"}, "Action": "sts:AssumeRole"}
        ],
    }
    _, caller_arn = _make_role(
        ctx, iam, "sim2real-xsvc-repl-caller-", caller_trust, {"Version": "2012-10-17", "Statement": base_statements}
    )
    # A twin caller made at the same moment that differs only by also holding kafka:TagResource.
    tag_statement = {
        "Effect": "Allow",
        "Action": "kafka:TagResource",
        "Resource": replicators,
    }
    _, tagger_arn = _make_role(
        ctx,
        iam,
        "sim2real-xsvc-repl-tagger-",
        caller_trust,
        {"Version": "2012-10-17", "Statement": base_statements + [tag_statement]},
    )
    session = "replicator-caller"
    as_caller = ctx.client("kafka", creds=_assume(ctx, caller_arn, session))
    as_tagger = ctx.client("kafka", creds=_assume(ctx, tagger_arn, session))

    # One cluster named as both source and target: a request that passes authorization is
    # refused by its own validation, so no replicator is ever created.
    cluster = f"arn:{partition}:kafka:{region}:{account}:cluster/{ctx.unique_name('sim2real-src-')}/{uuid.uuid4()}-s1"
    name = ctx.unique_name("sim2real-xsvc-repl-")[:128]

    def create(client, with_tags):
        kw = {
            "ReplicatorName": name,
            "ServiceExecutionRoleArn": exec_role_arn,
            "KafkaClusters": [
                {"AmazonMskCluster": {"MskClusterArn": cluster}, "VpcConfig": {"SubnetIds": subnets}}
                for _ in range(2)
            ],
            "ReplicationInfoList": [
                {
                    "SourceKafkaClusterArn": cluster,
                    "TargetKafkaClusterArn": cluster,
                    "TargetCompressionType": "NONE",
                    "TopicReplication": {"TopicsToReplicate": [".*"]},
                    "ConsumerGroupReplication": {"ConsumerGroupsToReplicate": [".*"]},
                }
            ],
        }
        if with_tags:
            kw["Tags"] = {"sim2real": "tag-permission"}
        return client.create_replicator(**kw)

    kafka = ctx.client("kafka")
    ctx.on_cleanup(lambda: _delete_named_replicator(kafka, name))
    past_auth = (
        "BadRequestException",
        "Kafka cluster list contains duplicate cluster ARNs. Please ensure all the cluster ARNs are unique.",
    )

    # Control: without tags the caller's CreateReplicator grant suffices, and the request
    # reaches the service's own validation.
    control = _past_propagation(lambda: _refusal(lambda: create(as_caller, False)))
    assert control == past_auth, f"untagged request: expected {past_auth!r}, got {control!r}"

    # The same request with tags needs kafka:TagResource, which the caller lacks.
    denied = _refusal(lambda: create(as_caller, True))
    caller_session = caller_arn.replace(":iam::", ":sts::", 1).replace(":role/", ":assumed-role/", 1)
    expected = (
        "AccessDeniedException",
        f"User: {caller_session}/{session} is not authorized to perform: "
        f"kafka:TagResource on resource: {replicators} because no "
        "identity-based policy allows the kafka:TagResource action",
    )
    assert denied == expected, f"tagged request: expected {expected!r}, got {denied!r}"
    leaked = _replicators_named(kafka, name)
    assert leaked == [], f"a refused CreateReplicator left replicators named {name!r}: {len(leaked)}"

    # The twin that also holds kafka:TagResource sends the identical tagged request past
    # authorization, so the refusal above came from that one missing action.
    twin = _past_propagation(lambda: _refusal(lambda: create(as_tagger, True)))
    assert twin == past_auth, f"tagged request with kafka:TagResource: expected {past_auth!r}, got {twin!r}"
    assert _replicators_named(kafka, name) == [], f"no replicator named {name!r} may exist"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
