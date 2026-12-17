"""domain-owner-rule-receives-events-from-every-repository-in-the-domain."""

from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "domain-owner-rule-receives-events-from-every-repository-in-the-domain"
GROUP = "event-propagation"
SERVICES = ["codeartifact", "events"]

_WAIT_CAP_S = 150.0


def _budget_s(ctx, cap_s: float) -> float:
    """``cap_s``, cut to the runner's remaining time less a margin so the wait fails on its own."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 8.0))


def _gone_ok(undo, *codes: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _drop_domain(ca, domain: str) -> None:
    """DeleteDomain, backing off while the service still counts a repository in it."""
    for attempt in range(8):
        try:
            ca.delete_domain(domain=domain)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))


def _rule_live(ctx, ca, sqs, url: str, domain: str, repo: str) -> None:
    """Publish probe versions until one's event reaches the queue, so the rule is known to match."""
    for attempt in range(6):
        blob = f"probe {attempt}\n".encode()
        ca.publish_package_version(
            domain=domain, repository=repo, format="generic", namespace="sim2real-probe",
            package="rule-probe", packageVersion=f"0.0.{attempt}", assetContent=blob,
            assetName="probe.txt", assetSHA256=hashlib.sha256(blob).hexdigest())
        until = time.monotonic() + min(20.0, _budget_s(ctx, 20.0))
        while time.monotonic() < until:
            got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
            for msg in got.get("Messages", []):
                sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
                if json.loads(msg["Body"])["detail"]["packageName"] == "rule-probe":
                    return
    raise AssertionError("no probe publish reached the queue through the rule after 6 attempts")


@tags("axis:happy-path", "cap:c2", "concern:eventing", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A rule matching only the domain and its owning account receives publish events from every
    repository in that domain, each naming its own repository and this account as administrator.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/monitoring-events.html
    """
    ca = ctx.client("codeartifact")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    label = [{"key": "sim2real", "value": CHECK}]

    domain = ctx.unique_name("sim2real-xsvc-cadw-")
    ca.create_domain(domain=domain, tags=label)
    ctx.on_cleanup(lambda: _drop_domain(ca, domain))
    repos = []
    package_arns = {}
    for prefix in ("sim2real-xsvc-team-a-", "sim2real-xsvc-team-b-", "sim2real-xsvc-team-c-"):
        name = ctx.unique_name(prefix)
        made = ca.create_repository(domain=domain, repository=name, tags=label)
        ctx.on_cleanup(_gone_ok(lambda r=name: ca.delete_repository(domain=domain, repository=r),
                                "ResourceNotFoundException"))
        repos.append(name)
        package_arns[name] = made["repository"]["arn"]

    rule = ctx.unique_name("sim2real-xsvc-cadwrule-")
    pattern = {"source": ["aws.codeartifact"],
               "detail": {"domainName": [domain], "domainOwner": [ctx.account]}}
    rule_arn = events.put_rule(Name=rule, EventPattern=json.dumps(pattern),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_gone_ok(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-cadwq-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_gone_ok(lambda: sqs.delete_queue(QueueUrl=url),
                            "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(grant)})
    events.put_targets(Rule=rule, Targets=[{"Id": "owner", "Arn": queue_arn}])
    ctx.on_cleanup(_gone_ok(lambda: events.remove_targets(Rule=rule, Ids=["owner"]),
                            "ResourceNotFoundException"))
    _rule_live(ctx, ca, sqs, url, domain, repos[0])

    ns, package = "sim2real-shared", "evt-fanin"
    package_arns = {r: a.replace(":repository/", ":package/", 1) + f"/generic/{ns}/{package}"
                    for r, a in package_arns.items()}
    revisions = {}
    for i, repo in enumerate(repos):
        blob = f"repository {i} publishes its own copy\n".encode()
        ca.publish_package_version(
            domain=domain, repository=repo, format="generic", namespace=ns, package=package,
            packageVersion="1.0.0", assetContent=blob, assetName="part.txt",
            assetSHA256=hashlib.sha256(blob).hexdigest())
        revisions[repo] = ca.describe_package_version(
            domain=domain, repository=repo, format="generic", namespace=ns, package=package,
            packageVersion="1.0.0")["packageVersion"]["revision"]

    got: dict = {}
    deadline = time.monotonic() + _budget_s(ctx, _WAIT_CAP_S)
    while set(got) != set(repos):
        left = deadline - time.monotonic()
        assert left > 0, (
            f"events arrived from {len(got)} of {len(repos)} repositories in the domain; "
            f"missing {sorted(set(repos) - set(got))!r}")
        resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=max(1, min(10, int(left))))
        for msg in resp.get("Messages", []):
            body = json.loads(msg["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            if body["detail"]["packageName"] == "rule-probe":
                continue
            repo = body["detail"]["repositoryName"]
            assert repo in repos, f"an event names repository {repo!r}, not one of this domain's"
            got.setdefault(repo, body)

    for repo, e in got.items():
        d = e["detail"]
        assert (e["source"], e["detail-type"], e["account"], e["region"]) == (
            "aws.codeartifact", "CodeArtifact Package Version State Change", ctx.account,
            ctx.region), (
            f"the {repo} event envelope is {(e['source'], e['detail-type'], e['region'])!r}")
        assert e["resources"] == [package_arns[repo]], (
            f"the {repo} event names resources {e['resources']!r}, not that repository's package")
        assert (d["domainOwner"], d["repositoryAdministrator"]) == (ctx.account, ctx.account), (
            "the event names a domain owner or repository administrator other than this account")
        assert (d["packageNamespace"], d["packageName"], d["packageVersion"],
                d["operationType"]) == (ns, package, "1.0.0", "Created"), (
            f"the {repo} event describes "
            f"{(d['packageNamespace'], d['packageName'], d['packageVersion'], d['operationType'])!r}")
        assert d["packageVersionRevision"] == revisions[repo], (
            f"the {repo} event's revision is not the one DescribePackageVersion reports for that "
            f"repository; revisions match another repository: "
            f"{[r for r, rev in revisions.items() if rev == d['packageVersionRevision']]!r}")

    assert len({revisions[r] for r in repos}) == len(repos), (
        "three repositories holding different content reported a shared revision")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
