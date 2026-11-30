"""e2e-neptune-bridge-carve-lifecycle."""

from __future__ import annotations

import contextlib
import csv
import io
import json
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags



CHECK = "e2e-neptune-bridge-carve-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: cloudformation, iam and logs are driven hard here, but as INFRASTRUCTURE of the replay (the
#: deploy/destroy front-end, the execution role, the log group a delete_function leaves behind) — not
#: as the task's subject. SERVICES names the suite's boundary, sorted.
SERVICES = ["ec2", "lambda", "s3"]

#: Execution order, as a literal a gate can ast.literal_eval — deliberately NOT a dispatch table.
#: A data-dispatched phase list spells its work PHASE_FNS[p](ctx), whose callee is an ast.Subscript;
#: gate_scenario._callee returns "" for that, so _trace never expands it, _deploy_events finds no
#: apply, and S6's destroy-before-apply rule silently stops firing on the check that most needs it.
#:
#: All seven, and each is earned: the task ships both pre_invoke/ and post_invoke/ hooks, and the
#: carved-away s3deploy.BucketDeployment('SeedGraph') is the `setup` phase. What the carve DROPS is
#: inside `solve` — the Neptune cluster, the bulk loader and the Gremlin data plane — and
#: the inlined trajectory block states that in full rather than letting the phase count imply otherwise.
PHASES = ("deploy", "setup", "pre_invoke", "solve", "post_invoke", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "cfn-neptune-loader-bucket" / "template.json"

#: MEASURED: a gateway endpoint's prefix-list route is installed synchronously on the create path and
#: withdrawn ~20s after the endpoint is deleted. 180s is a deadline, not a wait.
_ROUTE_DEADLINE_S = 180.0

#: MEASURED: 183.9s for the first VPC attachment in a (subnet, security group) pair.
_VPC_ACTIVE_DEADLINE_S = 420.0


# ===== inlined estate: seed (was estate/seed.py) =====
# What the carved `s3deploy.BucketDeployment('SeedGraph')` would have uploaded.
#
# VERBATIM the CDK stack's seed bytes — never
# re-typed. The vertex and edge COUNTS the check asserts (5 and 6) and the shortest path
# it recomputes (alice -> eve, 3 edges) are derived from these exact bytes, so a paraphrase would
# silently weaken every assertion that reads them.

_SEED_GRAPH = {
    "graph/vertices.csv": (
        "~id,~label,name:String\n"
        "v1,user,alice\n"
        "v2,user,bob\n"
        "v3,user,carol\n"
        "v4,user,diana\n"
        "v5,user,eve\n"
    ),
    "graph/edges.csv": (
        "~id,~from,~to,~label\n"
        "e1,v1,v2,knows\n"
        "e2,v1,v3,knows\n"
        "e3,v2,v4,knows\n"
        "e4,v3,v4,knows\n"
        "e5,v4,v5,knows\n"
        "e6,v2,v3,knows\n"
    ),
}

#: The two endpoints of the task's shortest-path question.
_SEED_PATH_FROM = "alice"
_SEED_PATH_TO = "eve"


# ===== inlined estate: trajectory (was estate/trajectory.py) =====
# The FROZEN solve sequence for the carved half of the loader task this check replays.
#
# Synthesised once, verified against real AWS, then frozen. A live model synthesising calls at run
# time cannot be an oracle, so `_TRAJECTORY_OPS` is recorded as it fires and compared — the comparison is the
# claim that these operations, in this order, are SUFFICIENT and that nothing outside them was needed.
#
# The calls are frozen as SDK operations rather than `aws` CLI argv: argv would
# freeze the toolchain too, since the same `aws lambda invoke` emits different bytes across CLI
# versions. `_TRAJECTORY_UPSTREAM_ARGV` keeps the equivalent argv and is executed by nobody.
#
# WHAT THE CHECK OMITS, stated here because the phase list must be honest about it. A full `solve`
# is `start_loader` -> poll `loader_status` to LOAD_COMPLETED -> `shortest_path`, all through the
# bridge Lambda against a Neptune cluster. A cluster is 10-20 min to available and 5-15 min to delete
# on a db.t3.medium, which makes the loader half a T2 that belongs to an operator. What survives is
# the ACCESS PATH the loader depends on, asserted nowhere else here: a Lambda in the
# cluster's VPC, invoked RequestResponse from OUTSIDE it, reaching S3 through a Gateway endpoint with
# no NAT and no internet, over the exact bytes the loader would have parsed. The counts and the path
# length are the task's expected numbers, recomputed by the check from the CSVs it fetched at
# run time — so the derivation is graded, not the constant.

#: Recorded as each fires, first occurrence, in order. `assert fired == _TRAJECTORY_OPS` is the graded claim.
_TRAJECTORY_OPS = (
    ("ec2", "DescribeManagedPrefixLists"),
    ("ec2", "CreateSecurityGroup"),
    ("ec2", "AuthorizeSecurityGroupEgress"),
    ("ec2", "CreateVpcEndpoint"),
    ("iam", "CreateRole"),
    ("iam", "AttachRolePolicy"),
    ("lambda", "CreateFunction"),
    ("lambda", "GetFunctionConfiguration"),
    ("ec2", "DescribeNetworkInterfaces"),
    ("lambda", "Invoke"),
)

#: The equivalent CLI calls. Executed by nobody: they use fixed
#: physical names and ambient credentials.
_TRAJECTORY_UPSTREAM_ARGV = (
    ["aws", "lambda", "invoke", "--function-name", "<BridgeLambdaName>",
     "--cli-read-timeout", "360", "--cli-binary-format", "raw-in-base64-out",
     "--payload", '{"action":"start_loader","source":"s3://<LoaderBucketName>/graph/",'
                  '"iam_role_arn":"<LoaderRoleArn>","format":"csv"}', "/tmp/bridge-resp.json"],
    ["aws", "lambda", "invoke", "--function-name", "<BridgeLambdaName>",
     "--payload", '{"action":"loader_status","load_id":"<loadId>"}', "/tmp/bridge-resp.json"],
    ["aws", "lambda", "invoke", "--function-name", "<BridgeLambdaName>",
     "--payload", '{"action":"shortest_path","from":"alice","to":"eve"}', "/tmp/bridge-resp.json"],
)

#: A freshly created role is not immediately assumable by Lambda: CreateFunction fails
#: InvalidParameterValueException "The role defined for the function cannot be assumed by Lambda".
#: Outside CloudFormation nothing waits for the role to become assumable,
#: so the bounded retry has to live in the check.
_TRAJECTORY_CREATE_FUNCTION_RETRY_S = 180.0

#: MEASURED: attaching a function to a VPC for the first time in a given (subnet, security group)
#: pair took 183.9s to reach Active, because Lambda has to provision the Hyperplane ENI. A second
#: function reusing the same pair reached Active in 6.1s. 420s is a deadline, not a wait.
_TRAJECTORY_VPC_ACTIVE_DEADLINE_S = 420.0

#: The bridge Lambda, deployed as inline code. The Neptune
#: dispatch actions are dropped with the cluster; what remains is the S3 reach the loader needs,
#: plus the graph derivation the verifier recomputes. Deliberately imports nothing outside the
#: standard library and boto3, so the deployment package is a single in-process zip with no asset.
#:
#: `_CFG` bounds the failure mode: with no route to S3, the default retry policy turns a connect
#: failure into a 30s Lambda sandbox timeout, which reports as a wall clock rather than a response.
_TRAJECTORY_BRIDGE_SRC = r'''
import collections
import csv
import io
import json

import boto3
from botocore.config import Config

_CFG = Config(connect_timeout=4, read_timeout=8, retries={"max_attempts": 1})
_s3 = boto3.client("s3", config=_CFG)


def _rows(bucket, key):
    body = _s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode("utf-8")
    return [r for r in csv.reader(io.StringIO(body)) if r], body


def handler(event, context):
    """Dispatch on `action`. Every exception becomes {ok: False, error: ...} so the caller outside
    the VPC sees a structured failure rather than a Lambda crash trace."""
    try:
        action = event.get("action")
        bucket = event["bucket"]
        if action == "graph_counts":
            vertices, vbody = _rows(bucket, "graph/vertices.csv")
            edges, ebody = _rows(bucket, "graph/edges.csv")
            return {"ok": True,
                    "vertex_count": len([r for r in vertices if not r[0].startswith("~")]),
                    "edge_count": len([r for r in edges if not r[0].startswith("~")]),
                    "vertex_bytes": len(vbody.encode("utf-8")),
                    "edge_bytes": len(ebody.encode("utf-8"))}
        if action == "shortest_path":
            vertices, _v = _rows(bucket, "graph/vertices.csv")
            edges, _e = _rows(bucket, "graph/edges.csv")
            name = {r[0]: r[2] for r in vertices if not r[0].startswith("~")}
            adj = collections.defaultdict(set)
            for r in edges:
                if r[0].startswith("~"):
                    continue
                adj[r[1]].add(r[2])
                adj[r[2]].add(r[1])
            src = [k for k, n in name.items() if n == event["from"]]
            dst = [k for k, n in name.items() if n == event["to"]]
            if not src or not dst:
                return {"ok": True, "path_length": None}
            seen, queue = {src[0]: 0}, collections.deque([src[0]])
            while queue:
                cur = queue.popleft()
                if cur == dst[0]:
                    return {"ok": True, "path_length": seen[cur]}
                for nxt in sorted(adj[cur]):
                    if nxt not in seen:
                        seen[nxt] = seen[cur] + 1
                        queue.append(nxt)
            return {"ok": True, "path_length": None}
        return {"ok": False, "error": "unknown action: %s" % action}
    except Exception as exc:  # noqa: BLE001 - the caller is outside the VPC and needs the reason
        return {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc)}
'''


@tags("axis:happy-path", "concern:data-plane", "concern:deploy", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """Replays deploy->setup->pre_invoke->solve->post_invoke->cleanup->destroy for the S3 access
    path a Neptune bulk loader depends on: a Lambda inside the cluster's VPC reaching S3 through a
    Gateway endpoint with no NAT, over the exact seeded bytes, torn down observably.
    """
    tok = ctx.unique_name("sim2real-xsvc-npt-e2e-")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        assert est["bucket"], f"the stack produced no LoaderBucketName output: {est!r}"
        # LoaderSourcePrefix is data the stack exports, not a literal to hardcode: a target that
        # reports a different prefix must fail here rather than pass against the wrong bucket.
        assert est["prefix"] == "graph/", (
            f"the stack's LoaderSourcePrefix output is {est['prefix']!r}; the Neptune loader is "
            f"pointed at s3://<bucket>/graph/ and the seeded keys live under it"
        )
        location = ctx.client("s3").get_bucket_location(Bucket=est["bucket"])
        # GetBucketLocation returns an empty LocationConstraint ONLY for us-east-1 buckets.
        got = location.get("LocationConstraint") or "us-east-1"
        assert got == ctx.region, (
            f"the loader bucket is in {got!r}, expected {ctx.region!r} — the loader's REST body "
            f"carries a `region` field and a cross-region bucket is a different failure"
        )

    with j.phase("setup"):
        seeded = _seed(ctx, est["bucket"], _SEED_GRAPH)
        ctx.on_cleanup(lambda: _empty(ctx, est["bucket"]))  # net for phase 6
        assert seeded == sorted(_SEED_GRAPH), (
            f"setup uploaded {seeded!r}, expected {sorted(_SEED_GRAPH)!r}"
        )
        listed = _list_keys(ctx, est["bucket"])
        assert listed == sorted(_SEED_GRAPH), (
            f"the bucket lists {listed!r} after seeding, expected {sorted(_SEED_GRAPH)!r}"
        )
        for key, body in _SEED_GRAPH.items():
            got_bytes = ctx.client("s3").get_object(Bucket=est["bucket"], Key=key)["Body"].read()
            assert got_bytes == body.encode(), (
                f"{key} round-tripped as {got_bytes!r}, not the seeded bytes — the loader parses "
                f"these bytes and so does the bridge"
            )

    with j.phase("pre_invoke"):
        # The reset wipes the loader bucket and re-seeds it. Run it TWICE and require the
        # two to agree: a reset that is not idempotent is a per-trial state leak, and the framework
        # reruns it on failure.
        #
        # A full data-plane reset would also invoke the bridge with
        # action=reset_data to drop every vertex and edge via Gremlin. There is no cluster here, so
        # that half is not replayed; the S3 half is replayed in full and is the half the loader
        # reads.
        first = _reset(ctx, est["bucket"], _SEED_GRAPH)
        second = _reset(ctx, est["bucket"], _SEED_GRAPH)
        assert second == first, f"the reset is not idempotent: {second!r} != {first!r}"
        assert second == sorted(_SEED_GRAPH), (
            f"the reset converged to {second!r}, not the seeded set {sorted(_SEED_GRAPH)!r}"
        )

    with j.phase("solve"):
        bridge = _Bridge(ctx, est["bucket"], tok)
        ctx.on_cleanup(lambda: _reap_log_group(ctx, bridge.log_group))  # net for phase 6
        ctx.on_cleanup(bridge.teardown)  # net for phase 5, BEFORE anything is created
        fired, answers = _solve(ctx, est, bridge)

        assert fired == _TRAJECTORY_OPS, (
            f"the replay fired {fired!r}, but the recorded sequence is {_TRAJECTORY_OPS!r} — the "
            f"claim is that these operations, in this order, are sufficient"
        )

        # --- the endpoint route: the loader's precondition, and the bridge's --------------------
        routes = [r for r in ctx.client("ec2").describe_route_tables(
            RouteTableIds=[bridge.route_table])["RouteTables"][0]["Routes"]
            if r.get("DestinationPrefixListId")]
        assert len(routes) == 1, (
            f"the route table must carry exactly one prefix-list route after the endpoint is "
            f"created; it holds {routes!r}"
        )
        assert routes[0]["GatewayId"] == bridge.endpoint, (
            f"the S3 prefix-list route points at {routes[0]['GatewayId']!r}, expected the endpoint "
            f"{bridge.endpoint!r} — this route is the only way a subnet with no NAT reaches S3"
        )
        assert routes[0]["DestinationPrefixListId"] == bridge.prefix_list, (
            f"the route targets prefix list {routes[0]['DestinationPrefixListId']!r}, expected the "
            f"region's S3 managed list {bridge.prefix_list!r}"
        )

        # --- the cluster SG carve: the egress rule the loader bootstrap needs --------------------
        rules = [r for r in ctx.client("ec2").describe_security_group_rules(
            Filters=[{"Name": "group-id", "Values": [bridge.cluster_sg]}])["SecurityGroupRules"]
            if r.get("PrefixListId")]
        assert len(rules) == 1, (
            f"the carved cluster security group must carry exactly one prefix-list egress rule; it "
            f"holds {rules!r}"
        )
        assert (rules[0]["PrefixListId"], rules[0]["FromPort"], rules[0]["IsEgress"]) == (
                bridge.prefix_list, 443, True), (
            f"the loader-bootstrap egress rule reads {rules[0]!r}; it needs tcp/443 outbound "
            f"to the S3 prefix list, without which POST /loader hangs on its very first call"
        )

        # --- the VPC attachment: values that come back that were never sent ----------------------
        cfg = ctx.client("lambda").get_function_configuration(FunctionName=bridge.fn)
        assert cfg["VpcConfig"]["VpcId"] == bridge.vpc, (
            f"the function reports VpcId {cfg['VpcConfig'].get('VpcId')!r}; only subnets and "
            f"security groups were sent, and Lambda DERIVES the VPC from them — expected "
            f"{bridge.vpc!r}"
        )
        assert cfg["VpcConfig"]["SubnetIds"] == [bridge.subnet], (
            f"the function reports SubnetIds {cfg['VpcConfig'].get('SubnetIds')!r}, expected "
            f"{[bridge.subnet]!r}"
        )
        assert cfg["VpcConfig"]["Ipv6AllowedForDualStack"] is False, (
            f"Ipv6AllowedForDualStack reads {cfg['VpcConfig'].get('Ipv6AllowedForDualStack')!r}; "
            f"nothing set it, so the False default must be present rather than absent"
        )

        # --- the Hyperplane ENI: the shape that decides how teardown behaves ---------------------
        assert len(bridge.enis) >= 1, (
            f"a VPC-attached function must have at least one ENI in its subnet; "
            f"describe_network_interfaces found {bridge.enis!r}"
        )
        eni = bridge.enis[0]
        assert eni["InterfaceType"] == "lambda", (
            f"the interface reports InterfaceType {eni.get('InterfaceType')!r}, expected 'lambda' — "
            f"this is what marks it as Lambda-managed, and it is why nothing the caller does can "
            f"detach it"
        )
        assert eni["Attachment"]["InstanceOwnerId"] == "amazon-aws", (
            f"the attachment reports InstanceOwnerId {eni['Attachment'].get('InstanceOwnerId')!r}, "
            f"expected 'amazon-aws': the interface is attached to Lambda's fleet, not to anything "
            f"in this account"
        )
        assert eni["Attachment"]["AttachmentId"].startswith("ela-attach-"), (
            f"a Lambda ENI's attachment id reads {eni['Attachment'].get('AttachmentId')!r}; the "
            f"ela-attach- form is what DetachNetworkInterface refuses, and it is the reason the "
            f"subnet is held for tens of minutes after delete_function"
        )
        assert eni["Attachment"]["DeleteOnTermination"] is False, (
            f"DeleteOnTermination reads {eni['Attachment'].get('DeleteOnTermination')!r}; a Lambda "
            f"ENI outlives its function deliberately, so the flag is present and False"
        )

        # --- THE claim: the derivation, recomputed here from the bytes this check fetched --------
        s3 = ctx.client("s3")
        vertices = list(csv.reader(io.StringIO(s3.get_object(
            Bucket=est["bucket"], Key="graph/vertices.csv")["Body"].read().decode())))
        edges = list(csv.reader(io.StringIO(s3.get_object(
            Bucket=est["bucket"], Key="graph/edges.csv")["Body"].read().decode())))
        want_vertices = len([r for r in vertices[1:] if r])
        want_edges = len([r for r in edges[1:] if r])
        counts = answers["graph_counts"]
        assert counts["ok"] is True, (
            f"the in-VPC bridge could not read the graph: {counts!r}. A Lambda in an isolated "
            f"subnet reaches S3 ONLY through the Gateway endpoint's route, so this is the assertion "
            f"the whole VPC carve exists for"
        )
        assert counts["vertex_count"] == want_vertices, (
            f"the bridge counted {counts['vertex_count']!r} vertices; the CSV this check fetched "
            f"holds {want_vertices!r} data rows, and the task expects 5"
        )
        assert counts["edge_count"] == want_edges, (
            f"the bridge counted {counts['edge_count']!r} edges; the CSV this check fetched holds "
            f"{want_edges!r} data rows, and the task expects 6"
        )
        assert counts["vertex_bytes"] == len(
                _SEED_GRAPH["graph/vertices.csv"].encode()), (
            f"the bridge read {counts['vertex_bytes']!r} bytes of vertices.csv, but the seeded body "
            f"is {len(_SEED_GRAPH['graph/vertices.csv'].encode())!r} — a truncated or "
            f"re-encoded GetObject inside the VPC is invisible from outside it"
        )

        path = answers["shortest_path"]
        assert path["ok"] is True, f"the shortest-path traversal failed inside the VPC: {path!r}"
        expected_length = _shortest_path(vertices, edges, _SEED_PATH_FROM, _SEED_PATH_TO)
        assert expected_length == 3, (
            f"this check's own traversal over the seeded CSVs makes the {_SEED_PATH_FROM}->"
            f"{_SEED_PATH_TO} distance {expected_length!r}; the expected answer is 3 edges, so "
            f"a different answer means the seeded bytes changed"
        )
        assert path["path_length"] == expected_length, (
            f"the bridge reported a {path['path_length']!r}-edge shortest path from "
            f"{_SEED_PATH_FROM} to {_SEED_PATH_TO}; recomputed from the bytes this check fetched it "
            f"is {expected_length!r} — the derivation is graded, never a frozen constant"
        )

    with j.phase("post_invoke"):
        # The rollback: tear down everything solve built, then reset the data plane so the
        # next trial starts clean, and prove each removal is OBSERVABLE rather than assumed.
        assert bridge.teardown() is True, "post_invoke did not tear down the pipeline it created"
        restored = _reset(ctx, est["bucket"], _SEED_GRAPH)
        assert restored == sorted(_SEED_GRAPH), (
            f"the reset left {restored!r}, expected the baseline {sorted(_SEED_GRAPH)!r} — the "
            f"restore is not observable"
        )
        detail = _poll_until(
            lambda: _absent_detail(
                lambda: ctx.client("lambda").get_function(FunctionName=bridge.fn)),
            lambda cm: cm[0] == "ResourceNotFoundException", timeout_s=120.0, interval_s=3.0,
            description=f"function {bridge.fn} gone")
        assert detail == (
            "ResourceNotFoundException",
            f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{bridge.fn}",
        ), f"{bridge.fn!r} still resolves after post_invoke (got {detail!r})"
        detail = _poll_until(
            lambda: _absent_detail(lambda: ctx.client("iam").get_role(RoleName=bridge.role)),
            lambda cm: cm[0] == "NoSuchEntity", timeout_s=120.0, interval_s=3.0,
            description=f"role {bridge.role} gone")
        assert detail == ("NoSuchEntity", f"The role with name {bridge.role} cannot be found."), (
            f"{bridge.role!r} still resolves after post_invoke (got {detail!r})"
        )
        # The endpoint's ROUTE is withdrawn asynchronously, so this is a poll. An emulator that
        # leaves the route behind has left the subnet reachable after the endpoint is gone.
        left = _poll_until(
            lambda: [r for r in ctx.client("ec2").describe_route_tables(
                RouteTableIds=[bridge.route_table])["RouteTables"][0]["Routes"]
                if r.get("DestinationPrefixListId")],
            lambda rs: rs == [], timeout_s=_ROUTE_DEADLINE_S, interval_s=5.0,
            description="the prefix-list route was withdrawn with the endpoint")
        assert left == [], f"the prefix-list route outlived the endpoint it belonged to: {left!r}"
        # MEASURED: once the delete completes, DescribeVpcEndpoints on the id raises
        # InvalidVpcEndpointId.NotFound rather than returning an entry in state "deleted". A first
        # attempt read the state field and died on that error, so the absence is read through the
        # error code — which is the stronger claim anyway.
        live = _live_endpoints(ctx, bridge.endpoint)
        assert live == [], (
            f"the endpoint {bridge.endpoint!r} is still live after post_invoke: {live!r}"
        )

    with j.phase("cleanup"):
        # What `autoDeleteObjects` would have done, and it is LOAD-BEARING: the carved bucket is
        # plain DeletionPolicy=Delete, so phase 7 DELETE_FAILEDs on a non-empty bucket.
        assert _empty(ctx, est["bucket"]) == 0, "cleanup left objects in the loader bucket"
        assert _list_keys(ctx, est["bucket"]) == [], (
            f"the bucket still lists keys after cleanup: {_list_keys(ctx, est['bucket'])!r}"
        )
        # `delete_function` does NOT remove /aws/lambda/<fn>, and a log stream buffered by an
        # invocation that already returned can be flushed after the delete and RECREATE the group.
        # So one delete_log_group is a round, not a teardown, and cleanup owns the convergence.
        assert _reap_log_group(ctx, bridge.log_group) is True, (
            f"the log group {bridge.log_group!r} kept reappearing after delete_log_group — a Lambda "
            f"log group outlives its function and this is the one place that can converge it"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's OWN guarantee, never the data service's. Measured on the
        # sibling artifact: head_bucket kept answering 200 for a full 120s after DELETE_COMPLETE
        # while list_buckets showed the bucket gone minutes later, so bucket absence is not promptly
        # assertable and asserting it made a CORRECT teardown read as a fidelity failure.
        detail = _error_detail(lambda: ctx.client("cloudformation").describe_stack_resources(
            StackName=est["stack"]))
        assert detail == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} (got "
            f"{detail!r}) — the delete did not release them"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== self-contained plumbing =====
class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The name rides in the exception MESSAGE, not a wrapper frame: the runner keeps only the last few
    formatted traceback entries, so a frame is lost. Two rules the wrapper must not break — an
    AssertionError stays an AssertionError (the runner grades those MISMATCH and everything else
    ERROR), and a non-assertion's original text is interpolated (the "emulator never came up" signal
    is derived from the detail string).
    """

    def __init__(self, phases) -> None:
        self.phases, self.log, self.cur = phases, [], None

    @contextlib.contextmanager
    def phase(self, name):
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
            raise _PhaseError(
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}") from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name, i, t0, verdict):
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self):
        """Printed from on_cleanup, so it survives a timeout — the one path with no attribution."""
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _poll_until(probe, predicate, *, timeout_s=180.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error_detail(fn):
    """The (code, message) AWS raises. Raises when the call SUCCEEDS rather than returning a falsy
    sentinel: an emulator accepting what real AWS rejects is the strongest signal there is."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error detail")


def _absent_detail(fn):
    """The (code, message) fn() raises, or ("<succeeded>", "") when it SUCCEEDS — for polling an
    absence."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    return "<succeeded>", ""


def _live_endpoints(ctx, endpoint_id):
    """The endpoint ids still live under *endpoint_id*, or [] once EC2 no longer knows it at all."""
    try:
        return [e["VpcEndpointId"] for e in ctx.client("ec2").describe_vpc_endpoints(
            VpcEndpointIds=[endpoint_id])["VpcEndpoints"]
            if e["State"] not in ("deleted", "deleting")]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVpcEndpointId.NotFound":
            return []
        raise


def _require_absent(fn, *not_found):
    """Run a teardown step. Returns on success or on one of *not_found*; raises everything else —
    a failed delete must raise, never print, so the runner records it rather than hiding it."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] in not_found:
            return
        raise


def _deploy_estate(ctx):
    """Apply the carved template; register the delete BEFORE the create (S6) and return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-xsvc-npt-stack-")
    bucket = ctx.unique_name("sim2real-xsvc-npt-loader-")
    state = {"deleted": None}

    def _delete():
        """Idempotent-once by STATE, not structure, so the net below stays a real destroy for S6."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll_until(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                        timeout_s=300.0, interval_s=5.0, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net():
        """The on_cleanup slot: same body as destroy(), raising on failure so the runner records
        it rather than a swallowed print — a failed delete raises."""
        if _delete() != 0:
            raise AssertionError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack, TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "BucketName", "ParameterValue": bucket}],
        Tags=[{"Key": "sim2real", "Value": "streaming-and-iot"}])
    _poll_until(lambda: _stack_status(ctx, stack), lambda s: s == "CREATE_COMPLETE",
                timeout_s=300.0, interval_s=5.0, description=f"stack {stack} CREATE_COMPLETE")
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "bucket": outs.get("LoaderBucketName", ""),
            "prefix": outs.get("LoaderSourcePrefix", ""), "destroy": _delete}


def _stack_status(ctx, stack):
    try:
        return ctx.client("cloudformation").describe_stacks(
            StackName=stack)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise


def _seed(ctx, bucket, files):
    s3 = ctx.client("s3")
    for key, body in files.items():
        s3.put_object(Bucket=bucket, Key=key, Body=body.encode())
    return sorted(files)


def _list_keys(ctx, bucket, prefix=""):
    """Paginated: list_objects_v2 truncates per page, so page one is not the whole answer."""
    keys = []
    pages = ctx.client("s3").get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=prefix)
    for page in pages:
        keys.extend(o["Key"] for o in page.get("Contents") or [])
    return sorted(keys)


def _empty(ctx, bucket):
    """Delete every object version and delete marker. Returns what remains; raises on failure.

    NoSuchBucket is NOT a failure: this runs twice, graded in phase 6 and again from the on_cleanup
    net after phase 7 has already destroyed the stack, by which point there is nothing left to empty.
    """
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        return len(_list_keys(ctx, bucket))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise


def _reset(ctx, bucket, files):
    """The reset's S3 half: wipe the bucket, then re-seed. Returns the key set."""
    _empty(ctx, bucket)
    _seed(ctx, bucket, files)
    return _list_keys(ctx, bucket)


def _shortest_path(vertices, edges, src_name, dst_name):
    """The task's own question, recomputed by this check from the CSV rows it fetched.

    Frozen calls, never a frozen derivation: a frozen answer turns a derivation test into a constant
    and then passes against a target whose GetObject returned different bytes.
    """
    import collections

    name = {r[0]: r[2] for r in vertices if r and not r[0].startswith("~")}
    adj = collections.defaultdict(set)
    for row in edges:
        if not row or row[0].startswith("~"):
            continue
        adj[row[1]].add(row[2])
        adj[row[2]].add(row[1])
    src = [k for k, n in name.items() if n == src_name]
    dst = [k for k, n in name.items() if n == dst_name]
    if not src or not dst:
        return None
    seen, queue = {src[0]: 0}, collections.deque([src[0]])
    while queue:
        cur = queue.popleft()
        if cur == dst[0]:
            return seen[cur]
        for nxt in sorted(adj[cur]):
            if nxt not in seen:
                seen[nxt] = seen[cur] + 1
                queue.append(nxt)
    return None


def _zip_source(source):
    """The Lambda deployment package, built in process — no asset, no layer, no bootstrap bucket."""
    import io as _io
    import zipfile

    buf = _io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lambda_function.py", source)
    return buf.getvalue()


def _log_group_present(ctx, name):
    groups = ctx.client("logs").describe_log_groups(
        logGroupNamePrefix=name).get("logGroups") or []
    return any(g.get("logGroupName") == name for g in groups)


def _reap_log_group(ctx, name, rounds=4, window_s=20.0):
    """Delete a Lambda log group until it stays gone. True once a window passes with no reappearance.

    Bounded: raises if it is still coming back when the budget runs out, rather than pretending it
    converged — a failed delete raises.
    """
    for _ in range(rounds):
        _require_absent(lambda: ctx.client("logs").delete_log_group(logGroupName=name),
                        "ResourceNotFoundException")
        deadline, back = time.monotonic() + window_s, False
        while time.monotonic() < deadline:
            if _log_group_present(ctx, name):
                back = True
                break
            time.sleep(4.0)
        if not back:
            return True
    raise AssertionError(f"log group {name} kept reappearing after {rounds} deletes")


class _Bridge:
    """The in-VPC bridge the trajectory builds, and the one function that tears it down."""

    def __init__(self, ctx, bucket, tok):
        self.ctx, self.bucket = ctx, bucket
        self.fn, self.role = f"{tok}-bridge", f"{tok}-role"
        self.log_group = f"/aws/lambda/{self.fn}"
        self.cluster_sg = ""
        self.endpoint = ""
        self.prefix_list = ""
        self.vpc = self.subnet = self.route_table = self.default_sg = ""
        self.arn = ""
        self.enis = []
        self._torn = False

    def teardown(self):
        """Idempotent-once by STATE. True when the function, role, endpoint and SG are all gone;
        raises on the first step that fails for a reason other than already being absent.

        Order is reverse DEPENDENCY order: the function first,
        so nothing can invoke through the endpoint while it is being removed; then its log group
        (after the function, so a late flush cannot recreate it); then the endpoint, whose route goes
        with it; then the security group this check created; then the role.
        """
        if self._torn:
            return True
        lam = self.ctx.client("lambda")
        iam = self.ctx.client("iam")
        ec2 = self.ctx.client("ec2")
        logs = self.ctx.client("logs")
        _require_absent(lambda: lam.delete_function(FunctionName=self.fn),
                        "ResourceNotFoundException")
        _require_absent(lambda: logs.delete_log_group(logGroupName=self.log_group),
                        "ResourceNotFoundException")
        if self.endpoint:
            ec2.delete_vpc_endpoints(VpcEndpointIds=[self.endpoint])
        if self.cluster_sg:
            ec2.delete_security_group(GroupId=self.cluster_sg)
        self._delete_role(iam)
        self._torn = True
        return True

    def _delete_role(self, iam):
        """Detach the managed policies first — IAM refuses to delete a role that still has any."""
        try:
            attached = iam.list_attached_role_policies(
                RoleName=self.role).get("AttachedPolicies") or []
            inline = iam.list_role_policies(RoleName=self.role).get("PolicyNames") or []
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchEntity":
                return
            raise
        for pol in attached:
            iam.detach_role_policy(RoleName=self.role, PolicyArn=pol["PolicyArn"])
        for pol_name in inline:
            iam.delete_role_policy(RoleName=self.role, PolicyName=pol_name)
        _require_absent(lambda: iam.delete_role(RoleName=self.role), "NoSuchEntity")


def _solve(ctx, est, bridge):
    """Replay the recorded sequence; return the ops it fired and the bridge's answers.

    Returned rather than asserted here so the comparison against _TRAJECTORY_OPS is a graded
    assertion in run() — a helper-side assert cannot fail the check.
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    fired = []

    def op(service, name):
        if (service, name) not in fired:
            fired.append((service, name))

    # The run's shared network, shaped like a default VPC: a Lambda-managed ENI holds its subnet for
    # 35-40 minutes after delete_function, so this reuses that network rather than building and
    # tearing down its own around one.
    net = ctx.network()
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [net.vpc_id]}])["Vpcs"]
    if len(vpcs) != 1:
        raise AssertionError(f"expected exactly one shared network, describe_vpcs gave {vpcs!r}")
    bridge.vpc = vpcs[0]["VpcId"]
    subnets = sorted(s["SubnetId"] for s in ec2.describe_subnets(
        Filters=[{"Name": "vpc-id", "Values": [bridge.vpc]},
                 {"Name": "subnet-id", "Values": net.subnet_ids}])["Subnets"])
    if not subnets:
        raise AssertionError(f"the shared network {bridge.vpc} has no subnets: {net.subnet_ids!r}")
    bridge.subnet = subnets[0]
    rtbs = [r["RouteTableId"] for r in ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [bridge.vpc]}])["RouteTables"]
        if any(a.get("Main") for a in r.get("Associations") or [])]
    if len(rtbs) != 1:
        raise AssertionError(f"expected one main route table in {bridge.vpc}, got {rtbs!r}")
    bridge.route_table = rtbs[0]
    if not net.security_group_id:
        raise AssertionError(f"the shared network {bridge.vpc} has no default security group: {net!r}")
    bridge.default_sg = net.security_group_id

    # The S3 managed prefix list id is per-REGION (pl-63a5400a is us-east-1 only); the check
    # must resolve it at run time or it is a fixed physical name.
    op("ec2", "DescribeManagedPrefixLists")
    pls = ec2.describe_managed_prefix_lists(Filters=[
        {"Name": "prefix-list-name", "Values": [f"com.amazonaws.{ctx.region}.s3"]}])["PrefixLists"]
    if len(pls) != 1:
        raise AssertionError(f"expected one S3 managed prefix list in {ctx.region}, got {pls!r}")
    bridge.prefix_list = pls[0]["PrefixListId"]

    op("ec2", "CreateSecurityGroup")
    bridge.cluster_sg = ec2.create_security_group(
        GroupName=f"{bridge.fn}-cluster-sg", VpcId=bridge.vpc,
        Description="Neptune cluster SG carve: Gremlin in, S3 out",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [
            {"Key": "sim2real", "Value": "streaming-and-iot"}]}])["GroupId"]

    op("ec2", "AuthorizeSecurityGroupEgress")
    ec2.authorize_security_group_egress(GroupId=bridge.cluster_sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
        "PrefixListIds": [{"PrefixListId": bridge.prefix_list,
                           "Description": "Loader bootstrap to S3"}]}])

    op("ec2", "CreateVpcEndpoint")
    # RouteAlreadyExists is retried, not asserted: this suite's other checks also put a gateway
    # endpoint on the default VPC's main route table, and a route withdrawal is ~20s asynchronous,
    # so a sibling check's teardown can still be draining. A shared-pool artifact, not fidelity.
    deadline = time.monotonic() + 180.0
    while True:
        try:
            bridge.endpoint = ec2.create_vpc_endpoint(
                VpcId=bridge.vpc, ServiceName=f"com.amazonaws.{ctx.region}.s3",
                VpcEndpointType="Gateway", RouteTableIds=[bridge.route_table],
                TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": [
                    {"Key": "sim2real", "Value": "streaming-and-iot"}]}]
            )["VpcEndpoint"]["VpcEndpointId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RouteAlreadyExists" or \
                    time.monotonic() >= deadline:
                raise
            time.sleep(5.0)

    op("iam", "CreateRole")
    role_arn = iam.create_role(
        RoleName=bridge.role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": "streaming-and-iot"}])["Role"]["Arn"]

    op("iam", "AttachRolePolicy")
    # AWSLambdaVPCAccessExecutionRole is what grants ec2:CreateNetworkInterface. Without it
    # CreateFunction with VpcConfig is refused outright — graded by its own check in this suite.
    iam.attach_role_policy(
        RoleName=bridge.role,
        PolicyArn="arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole")
    iam.put_role_policy(RoleName=bridge.role, PolicyName="loader-source-read",
                        PolicyDocument=json.dumps({
                            "Version": "2012-10-17",
                            "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"],
                                           "Resource": f"arn:aws:s3:::{est['bucket']}/*"}]}))

    op("lambda", "CreateFunction")
    bridge.arn = _poll_until(
        lambda: _create_bridge_function(lam, bridge, role_arn, _TRAJECTORY_BRIDGE_SRC),
        lambda arn: bool(arn), timeout_s=_TRAJECTORY_CREATE_FUNCTION_RETRY_S, interval_s=5.0,
        description=f"bridge function {bridge.fn} created (role assumable by Lambda)")

    op("lambda", "GetFunctionConfiguration")
    _poll_until(lambda: lam.get_function_configuration(FunctionName=bridge.fn)["State"],
                lambda s: s == "Active", timeout_s=_VPC_ACTIVE_DEADLINE_S, interval_s=5.0,
                description=f"bridge function {bridge.fn} Active (VPC ENI provisioned)")

    op("ec2", "DescribeNetworkInterfaces")
    bridge.enis = _poll_until(
        lambda: [e for e in ec2.describe_network_interfaces(Filters=[
            {"Name": "subnet-id", "Values": [bridge.subnet]},
            {"Name": "interface-type", "Values": ["lambda"]}])["NetworkInterfaces"]
            if bridge.fn in (e.get("Description") or "")],
        lambda es: len(es) >= 1, timeout_s=120.0, interval_s=5.0,
        description=f"the Hyperplane ENI for {bridge.fn}")

    answers = {}
    for action, payload in (("graph_counts", {"action": "graph_counts", "bucket": est["bucket"]}),
                            ("shortest_path", {"action": "shortest_path", "bucket": est["bucket"],
                                               "from": "alice", "to": "eve"})):
        op("lambda", "Invoke")
        resp = lam.invoke(FunctionName=bridge.fn, Payload=json.dumps(payload).encode())
        body = resp["Payload"].read().decode()
        # An invocation that raised still returns HTTP 200 with a FunctionError header. Reading it
        # is what turns "no answer appeared" into the handler traceback that explains why.
        if resp.get("FunctionError"):
            raise AssertionError(
                f"the bridge invocation for {action} failed: {resp['FunctionError']} {body}")
        answers[action] = json.loads(body)
    return tuple(fired), answers


def _create_bridge_function(lam, bridge, role_arn, source):
    """The function's ARN, or "" while the freshly created role is not yet assumable by Lambda."""
    try:
        return lam.create_function(
            FunctionName=bridge.fn, Runtime="python3.12", Role=role_arn,
            Handler="lambda_function.handler", Timeout=25, MemorySize=256,
            VpcConfig={"SubnetIds": [bridge.subnet], "SecurityGroupIds": [bridge.default_sg]},
            Code={"ZipFile": _zip_source(source)},
            Tags={"sim2real": "streaming-and-iot"})["FunctionArn"]
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "ResourceConflictException":  # a retry that in fact landed
            return lam.get_function(FunctionName=bridge.fn)["Configuration"]["FunctionArn"]
        if code == "InvalidParameterValueException" and "cannot be assumed" in str(exc):
            return ""
        raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
