"""ecr-image-push-event-starts-a-state-machine-whose-input-is-the-event."""

from __future__ import annotations

import contextlib
import gzip
import hashlib
import io
import json
import tarfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecr-image-push-event-starts-a-state-machine-whose-input-is-the-event"
GROUP = "ecr-eventbridge-sfn-chain"
SERVICES = ["ecr", "events", "stepfunctions"]
#: The beats, in order; a failure names the one it stopped in.
PHASES = ("wire", "trigger", "far_end")


_TAG = {"Key": "sim2real", "Value": CHECK}


def _budget(ctx, want_s):
    """``want_s``, cut to end before the runner stops this check: a quarter of what is left, at
    most 45 s, stays for the assertions and teardown."""
    left = ctx.time_left()
    if left is None:
        return want_s
    return max(0.0, min(want_s, left - min(45.0, 0.25 * left)))


def _poll(ctx, read, done, budget_s, what, interval_s=2.0):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    budget = _budget(ctx, budget_s)
    deadline = time.monotonic() + budget
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget:.0f}s")
        time.sleep(interval_s)
        value = read()
    return value


class _PhaseError(Exception):
    """A non-assertion failure inside a phase, re-raised with the phase's name."""


class _Journal:
    """Phase attribution for an engine that records one verdict per check (rides in the message)."""

    def __init__(self, phases):
        self.phases, self.log, self.cur = phases, [], None

    @contextlib.contextmanager
    def phase(self, name):
        i, t0 = self.phases.index(name) + 1, time.monotonic()
        self.cur, tag = name, f"[phase {i}/{len(self.phases)} {name}]"
        print(f"  {tag}", flush=True)  # noqa: T201
        try:
            yield
        except AssertionError as exc:
            self.log.append((name, "MISMATCH", time.monotonic() - t0))
            raise AssertionError(f"{tag} {exc}") from exc
        except Exception as exc:
            self.log.append((name, "ERROR", time.monotonic() - t0))
            raise _PhaseError(f"{tag} {type(exc).__name__}: {exc}") from exc
        self.log.append((name, "PASS", time.monotonic() - t0))

    def dump(self):
        line = " ".join(f"{n}={v}/{s:.0f}s" for n, v, s in self.log)
        print(f"  [phases] {line}", flush=True)  # noqa: T201
        if len(self.log) < len(self.phases):
            depth = f"{len(self.log)}/{len(self.phases)} (stopped in {self.cur!r})"
            print(f"  [phases] DEPTH_REACHED={depth}", flush=True)  # noqa: T201


def _gone(fn, *codes):
    """A teardown running ``fn()`` that treats only the resource's own not-found codes as done."""

    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _delete_role(iam, name):
    """Delete the role and its inline policies; a role already gone is done."""
    try:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _role(ctx, name, principal, statements=()):
    """A role only ``principal``, acting for this account, may assume, with ``statements``
    inline; deleted at teardown."""
    iam = ctx.client("iam")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal},
                       "Action": "sts:AssumeRole",
                       "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}],
    }
    ctx.on_cleanup(lambda: _delete_role(iam, name))
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_TAG])[
        "Role"]["Arn"]
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="chain", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": list(statements)}))
    return arn


def _rule(ctx, name, pattern, target):
    """A default-bus rule for ``pattern`` whose one target is ``target``; returns the rule ARN."""
    events = ctx.client("events")
    ctx.on_cleanup(_gone(lambda: events.delete_rule(Name=name), "ResourceNotFoundException"))
    arn = events.put_rule(Name=name, EventPattern=json.dumps(pattern), Tags=[_TAG])["RuleArn"]
    ctx.on_cleanup(_gone(lambda: events.remove_targets(Rule=name, Ids=[target["Id"]]),
                         "ResourceNotFoundException"))
    put = events.put_targets(Rule=name, Targets=[target])
    assert put["FailedEntryCount"] == 0, f"the target was refused: {put['FailedEntries']!r}"
    return arn


def _envelope(ctx, event):
    """The envelope every AWS service event carries, for this chain's source and detail type."""
    assert event.get("source") == SOURCE, f"source was {event.get('source')!r}"
    assert event.get("detail-type") == DETAIL_TYPE, f"detail-type was {event.get('detail-type')!r}"
    assert event.get("version") == "0", f"version was {event.get('version')!r}"
    assert event.get("account") == ctx.account, "account was not the caller's account"
    assert event.get("region") == ctx.region, f"region was {event.get('region')!r}"
    assert isinstance(event.get("id"), str) and event["id"], f"id was {event.get('id')!r}"
    assert isinstance(event.get("time"), str) and event["time"].endswith("Z"), (
        f"time was {event.get('time')!r}"
    )


def _retry_new_role(ctx, create, code, what):
    """Call ``create`` until it stops failing with ``code`` (a new role not yet visible to the
    service) within the budget; the timeout names the service's last refusal."""
    last = {}

    def attempt():
        try:
            create()
            return True
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
            last["error"] = exc.response["Error"].get("Message")
            return False

    try:
        _poll(ctx, attempt, bool, 90, what)
    except AssertionError as exc:
        raise AssertionError(f"{exc}; last refusal: {last.get('error')!r}") from exc

SOURCE = "aws.ecr"
DETAIL_TYPE = "ECR Image Action"
#: PutImage under a new tag is cheap and repeatable: it covers a rule not yet in effect.
ATTEMPTS = 3
POLL_S = 60
#: Vended log delivery writes our machines' logs here; the shared policy admits only sim2real-*.
LOG_DIR = "/aws/vendedlogs/states/"
#: The account's one shared delivery policy (fixed name, kept across runs, never deleted).
DELIVERY_POLICY = "sim2real-vended-log-delivery"


def _blob(ecr, repo, data):
    """Upload ``data`` as one layer part; return its sha256 digest."""
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(repositoryName=repo, uploadId=upload, partFirstByte=0,
                          partLastByte=len(data) - 1, layerPartBlob=data)
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[digest])
    return digest


def _delete_machine(ctx, sfn, machine):
    """A teardown deleting the machine and waiting until it is gone: the delete is asynchronous,
    and its role and log group (deleted after it) must outlive it."""

    def exists():
        try:
            sfn.describe_state_machine(stateMachineArn=machine)
            return True
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                raise
            return False

    def run_undo() -> None:
        if exists():
            sfn.delete_state_machine(stateMachineArn=machine)
        _poll(ctx, exists, lambda e: not e, 120, f"state machine {machine} to be deleted",
              interval_s=5.0)

    return run_undo


def _settle_execution(ctx, sfn, execution):
    """A teardown that stops the execution if it still runs and waits until it has ended."""

    def status():
        return sfn.describe_execution(executionArn=execution)["status"]

    def run_undo() -> None:
        if status() == "RUNNING":
            try:
                sfn.stop_execution(executionArn=execution, cause="sim2real teardown")
            except ClientError:
                # A stop refused because it ended between the read and the stop is done.
                if status() == "RUNNING":
                    raise
        _poll(ctx, status, lambda s: s != "RUNNING", 60, f"execution {execution} to end")

    return run_undo


def _delivery_policy(logs, partition, region, account):
    """The account's one shared policy admitting vended log delivery to our machines' log groups.

    It is persistent shared state with a fixed name: put when missing or different (the same
    document twice is a no-op), never deleted, so each run finds it or puts it back.
    """
    doc = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Sid": "Sim2realVendedLogDelivery", "Effect": "Allow",
        "Principal": {"Service": "delivery.logs.amazonaws.com"},
        "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": f"arn:{partition}:logs:{region}:{account}:log-group:{LOG_DIR}sim2real-*:log-stream:*",
        "Condition": {"StringEquals": {"aws:SourceAccount": account},
                      "ArnLike": {"aws:SourceArn": f"arn:{partition}:logs:{region}:{account}:*"}},
    }]}, sort_keys=True)
    have = [p for p in logs.describe_resource_policies(policyScope="ACCOUNT").get(
        "resourcePolicies", []) if p.get("policyName") == DELIVERY_POLICY]
    if not have or json.loads(have[0]["policyDocument"]) != json.loads(doc):
        logs.put_resource_policy(policyName=DELIVERY_POLICY, policyDocument=doc)


def _chain(ctx):
    """Repository (image blobs) -> default-bus rule -> standard machine with one Pass state."""
    ecr = ctx.client("ecr")
    sfn = ctx.client("stepfunctions")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-ebecrsfn-")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    # The machine logs to a group of its own (state machines should log), through vended delivery.
    _delivery_policy(logs, partition, ctx.region, ctx.account)
    group = LOG_DIR + name
    ctx.on_cleanup(_gone(lambda: logs.delete_log_group(logGroupName=group),
                         "ResourceNotFoundException"))
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    group_arn = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:{group}:*"
    # Step Functions sets up the delivery with the machine's role; these actions take only "*".
    sfn_role = _role(ctx, name + "-sfn", "states.amazonaws.com", [
        {"Effect": "Allow", "Resource": "*", "Action": [
            "logs:CreateLogDelivery", "logs:GetLogDelivery", "logs:UpdateLogDelivery",
            "logs:DeleteLogDelivery", "logs:ListLogDeliveries", "logs:DescribeResourcePolicies",
            "logs:DescribeLogGroups"]}])
    machine_arn = f"arn:{partition}:states:{ctx.region}:{ctx.account}:stateMachine:{name}"
    ctx.on_cleanup(_delete_machine(ctx, sfn, machine_arn), holds_earlier=True)
    definition = {"StartAt": "Echo", "States": {"Echo": {"Type": "Pass", "End": True}}}
    made = {}

    def create():
        made["arn"] = sfn.create_state_machine(
            name=name, definition=json.dumps(definition), roleArn=sfn_role, type="STANDARD",
            loggingConfiguration={"level": "ALL", "includeExecutionData": False,
                                  "destinations": [{"cloudWatchLogsLogGroup": {
                                      "logGroupArn": group_arn}}]},
            tags=[{"key": "sim2real", "value": CHECK}],
        )["stateMachineArn"]

    # A new role (its trust, its log-delivery grant) is not yet visible to Step Functions:
    # retried within the budget.
    _retry_new_role(ctx, create, "AccessDeniedException", "the machine to accept its new role")
    assert made["arn"] == machine_arn, f"CreateStateMachine returned {made['arn']!r}"
    events_role = _role(ctx, name + "-events", "events.amazonaws.com", [
        {"Effect": "Allow", "Action": "states:StartExecution", "Resource": machine_arn}])
    pattern = {"source": [SOURCE], "detail-type": [DETAIL_TYPE],
               "detail": {"repository-name": [name], "action-type": ["PUSH"]}}
    _rule(ctx, name + "-rule", pattern, {"Id": "machine", "Arn": machine_arn, "RoleArn": events_role})
    # The repository last: nothing between its create and the end of the wiring can strand it.
    ctx.on_cleanup(_gone(lambda: ecr.delete_repository(repositoryName=name, force=True),
                         "RepositoryNotFoundException"))
    repo_arn = ecr.create_repository(repositoryName=name, imageTagMutability="IMMUTABLE",
                                     imageScanningConfiguration={"scanOnPush": True},
                                     tags=[_TAG])["repository"]["repositoryArn"]
    assert repo_arn.split(":")[1] == partition, f"CreateRepository returned {repo_arn!r}"
    # Repositories should carry a lifecycle policy; this one expires untagged images after a day.
    ecr.put_lifecycle_policy(repositoryName=name, lifecyclePolicyText=json.dumps({"rules": [{
        "rulePriority": 1, "description": "expire untagged images",
        "selection": {"tagStatus": "untagged", "countType": "sinceImagePushed",
                      "countUnit": "days", "countNumber": 1},
        "action": {"type": "expire"}}]}))
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w"):
        pass
    layer = gzip.compress(raw.getvalue(), mtime=0)
    config = json.dumps({
        "architecture": "amd64", "os": "linux", "config": {},
        "rootfs": {"type": "layers",
                   "diff_ids": ["sha256:" + hashlib.sha256(raw.getvalue()).hexdigest()]},
    }, sort_keys=True).encode()
    manifest = json.dumps({
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json",
                   "size": len(config), "digest": _blob(ecr, name, config)},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    "size": len(layer), "digest": _blob(ecr, name, layer)}],
    }, sort_keys=True)
    return {"repo": name, "machine": machine_arn, "manifest": manifest,
            "digest": "sha256:" + hashlib.sha256(manifest.encode()).hexdigest(), "tags": [],
            "settled": set()}


def _fire(ctx, chain, attempt):
    ecr = ctx.client("ecr")
    tag = f"push-{attempt}"
    image = ecr.put_image(repositoryName=chain["repo"], imageManifest=chain["manifest"],
                          imageTag=tag)["image"]
    assert image["imageId"]["imageDigest"] == chain["digest"], (
        f"PutImage returned {image['imageId']!r}"
    )
    chain["tags"].append(tag)


def _seen(ctx, chain):
    """The first SUCCEEDED execution of the machine whose input is this run's PUSH event."""
    sfn = ctx.client("stepfunctions")
    for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=chain["machine"]):
        for ex in page["executions"]:
            if ex["executionArn"] not in chain["settled"]:
                chain["settled"].add(ex["executionArn"])
                ctx.on_cleanup(_settle_execution(ctx, sfn, ex["executionArn"]))
            if ex["status"] != "SUCCEEDED":
                continue
            got = sfn.describe_execution(executionArn=ex["executionArn"])
            event = json.loads(got["input"])
            if event.get("detail", {}).get("image-tag") in chain["tags"]:
                return {"executionArn": got["executionArn"], "input": got["input"],
                        "output": got.get("output")}
    return None


def _assert_last(ctx, chain, hit):
    event = json.loads(hit["input"])
    _envelope(ctx, event)
    assert event.get("resources") == [], f"resources were {event.get('resources')!r}"
    d = event["detail"]
    tag = d.get("image-tag")
    assert tag in chain["tags"], f"image-tag was {tag!r}, expected one of {chain['tags']!r}"
    want = {"result": "SUCCESS", "repository-name": chain["repo"], "image-digest": chain["digest"],
            "action-type": "PUSH", "image-tag": tag,
            "manifest-media-type": "application/vnd.docker.distribution.manifest.v2+json",
            "artifact-media-type": "application/vnd.docker.container.image.v1+json"}
    assert d == want, f"detail was {d!r}, expected {want!r}"
    # A Pass state with no Parameters passes its input through: the execution saw the event whole.
    assert json.loads(hit["output"]) == event, f"output was {hit['output']!r}"


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:e2e", "concern:eventing", "dp:api", "edge:ecr>events:deliver", "edge:events>stepfunctions:invoke", "plane:data", "resource:account-singleton:logs-resource-policy")
def run(ctx) -> None:
    """Pushing an image (two uploaded blobs, then PutImage) starts, through a default-bus rule
    whose role may only states:StartExecution, a standard state machine whose execution input
    is the ECR Image Action PUSH event with the repository, digest, tag and media types.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/ecr-eventbridge.html
    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-targets.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/cw-logs.html
    """
    j = _Journal(PHASES)
    try:
        with j.phase("wire"):
            chain = _chain(ctx)
        with j.phase("trigger"):
            hit = None
            for attempt in range(ATTEMPTS):
                fired = time.monotonic()
                _fire(ctx, chain, attempt)
                deadline = fired + _budget(ctx, POLL_S)
                while hit is None and time.monotonic() < deadline:
                    hit = _seen(ctx, chain)
                    if hit is None:
                        time.sleep(2)
                if hit is not None:
                    latency = time.monotonic() - fired
                    print(f"  [latency] {latency:.1f}s attempt={attempt + 1}", flush=True)  # noqa: T201
                    print(f"  [last-hop] {json.dumps(hit, sort_keys=True, default=str)}", flush=True)  # noqa: T201
                    break
            assert hit is not None, f"nothing for this run reached the last hop after {ATTEMPTS} trigger(s)"
        with j.phase("far_end"):
            _assert_last(ctx, chain, hit)
    finally:
        j.dump()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
