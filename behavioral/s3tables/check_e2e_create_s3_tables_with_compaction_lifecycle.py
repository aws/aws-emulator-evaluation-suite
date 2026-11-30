"""e2e-create-s3-tables-with-compaction-lifecycle."""

from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-create-s3-tables-with-compaction-lifecycle"
GROUP = "deploy-e2e-lifecycle"
SERVICES = ["s3tables"]

#: The phases this TASK has. `setup` is omitted because the estate seeds
#: nothing; `pre_invoke` and
#: `post_invoke` are omitted because the task ships neither hook directory. Recorded as
#: `lifecycle.phases_omitted` on the artifact rather than invented here.
PHASES = ("deploy", "solve", "cleanup", "destroy")

#: Poll ceiling for one CloudFormation transition. Named so `simparityprobe.budget` can see it and
#: lift the suite's per-check budget; measured creates and deletes land in 10-15 s.
_STACK_DEADLINE_S = 600
#: Poll interval for a stack transition.
_STACK_POLL_S = 5


class _Trajectory:
    """The FROZEN operation sequence, verified against real AWS once and then compared, not
    improvised.

    A CLI invocation emits different bytes across versions, so freezing argv would freeze the
    toolchain rather than the behaviour; the sequence is recorded as SDK and Iceberg-REST
    operation names instead.
    """

    #: The ordered operations `solve` must fire, in this order and no other.
    OPS = (
        "s3tables.CreateTable:with_sort",
        "s3tables.CreateTable:without",
        "iceberg.LoadTable:with_sort",
        "iceberg.UpdateTable:add-sort-order",
        "iceberg.LoadTable:with_sort",
        "s3tables.PutTableMaintenanceConfiguration:with_sort",
        "s3tables.PutTableMaintenanceConfiguration:without",
    )

    #: The Iceberg schema the trajectory declares, verbatim.
    SCHEMA = {
        "iceberg": {
            "schema": {
                "fields": [
                    {"name": "user_id", "type": "string", "required": True},
                    {"name": "event_type", "type": "string", "required": True},
                    {"name": "event_timestamp", "type": "long", "required": True},
                    {"name": "session_id", "type": "string", "required": False},
                ]
            }
        }
    }

    #: The column the task sorts on. Its Iceberg field id is NOT frozen: it is read from the live
    #: metadata document, so the derivation is graded rather than the answer.
    SORT_COLUMN = "user_id"


class _Journal:
    """Per-phase attribution for a check the engine records one verdict for.

    The phase rides in the exception MESSAGE, never in a wrapper frame: `_failure_detail` keeps only
    the last three traceback entries, so a frame is lost. An `AssertionError` is re-raised as an
    `AssertionError` so it keeps grading MISMATCH; anything else becomes a `_PhaseError` whose text
    interpolates the original, so `looks_like_not_up` can still read it.
    """

    class _PhaseError(RuntimeError):
        pass

    def __init__(self, phases) -> None:
        self._phases = tuple(phases)
        self._timings: list[tuple[str, float]] = []

    def phase(self, name: str):
        assert name in self._phases, f"phase {name!r} is not in PHASES {self._phases!r}"
        journal = self

        class _Phase:
            def __enter__(self):
                self._started = time.monotonic()
                return self

            def __exit__(self, kind, value, traceback):
                elapsed = time.monotonic() - getattr(self, "_started", time.monotonic())
                journal._timings.append((name, elapsed))
                if value is None:
                    return False
                position = journal._phases.index(name) + 1
                prefix = f"[phase {position}/{len(journal._phases)} {name}]"
                if isinstance(value, AssertionError):
                    raise AssertionError(f"{prefix} {value}") from None
                raise _Journal._PhaseError(f"{prefix} {type(value).__name__}: {value}") from None

        return _Phase()

    def dump(self) -> None:
        line = ", ".join(f"{name}={elapsed:.1f}s" for name, elapsed in self._timings)
        print(f"[phases] {line}", file=sys.stderr)


def _paginate(client, op, key, **kwargs):
    """Every page of a list op, continuation token and all."""
    out, token = [], None
    while True:
        extra = {"continuationToken": token} if token else {}
        page = getattr(client, op)(**kwargs, **extra)
        out.extend(page.get(key) or [])
        token = page.get("continuationToken")
        if not token:
            return out


def _settle(fetch, expected, what, *, deadline_s=60.0, interval_s=1.0):
    """Poll a listing to an expected cardinality, then return its rows.

    S3 Tables listings are eventually consistent: ListTables can return an empty page for a second
    after CreateTable returned its ARN, so asserting the first read is a race against the service
    rather than a fidelity claim. The deadline is bounded, so a genuinely wrong count still fails
    and the message quotes what was there.
    """
    deadline = time.monotonic() + deadline_s
    while True:
        rows = fetch()
        if len(rows) == expected:
            return rows
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{what}: the listing settled at {len(rows)} rows after {deadline_s}s, expected "
                f"{expected}: {rows!r}"
            )
        time.sleep(interval_s)


def _error(fn, *args, **kwargs) -> tuple[str, str]:
    """The (code, message) a call raises. Raises if the call unexpectedly SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn(*args, **kwargs)
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(
        f"the call was expected to be rejected but succeeded, returning {result!r}"
    )


def _rest(ctx, method, path, *, body=None):
    """One SigV4-signed Iceberg REST request against the target's own s3tables endpoint.

    The base URL is read off the boto3 client, never written as a literal, so the same code
    addresses an emulator.
    """
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest

    client = ctx.client("s3tables")
    url = client.meta.endpoint_url.rstrip("/") + "/iceberg" + path
    data = json.dumps(body).encode() if body is not None else None
    request = AWSRequest(
        method=method,
        url=url,
        data=data,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    SigV4Auth(
        client._request_signer._credentials,
        client.meta.service_model.signing_name,
        client.meta.region_name,
    ).add_auth(request)
    prepared = request.prepare()
    sent = urllib.request.Request(
        prepared.url, data=data, method=method, headers=dict(prepared.headers)
    )
    try:
        with urllib.request.urlopen(sent, timeout=60) as response:
            raw = response.read().decode() or "{}"
            return response.status, json.loads(raw)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode()
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, {"_unparsed": raw[:400]}


def _await_stack(cfn, stack_name, *, expect):
    """Poll one stack to a terminal status. No bare sleep: the condition is the status itself."""
    deadline = time.monotonic() + _STACK_DEADLINE_S
    while True:
        status = cfn.describe_stacks(StackName=stack_name)["Stacks"][0]["StackStatus"]
        if status.endswith(("_COMPLETE", "_FAILED")):
            assert status == expect, (
                f"stack {stack_name!r} settled at {status!r}, expected {expect!r}; events: "
                f"{[(e['LogicalResourceId'], e['ResourceStatus'], e.get('ResourceStatusReason')) for e in cfn.describe_stack_events(StackName=stack_name)['StackEvents'][:5]]!r}"
            )
            return status
        assert time.monotonic() < deadline, (
            f"stack {stack_name!r} was still {status!r} after {_STACK_DEADLINE_S}s"
        )
        time.sleep(_STACK_POLL_S)


@tags("axis:happy-path", "concern:deploy", "concern:e2e", "concern:data-plane", "plane:control",
      "plane:data", "dp:endpoint", "cap:c1")
def run(ctx) -> None:
    """A CloudFormation-deployed S3 Tables estate runs a frozen Iceberg trajectory — two tables, a
    committed sort order, opposite compaction settings — then proves `cleanup` GATES `destroy`: an
    un-emptied namespace refuses deletion, leaving the stack's own teardown DELETE_FAILED."""
    cfn = ctx.client("cloudformation")
    s3t = ctx.client("s3tables")
    journal = _Journal(PHASES)
    ctx.on_cleanup(journal.dump)  # registered FIRST, so LIFO pops it LAST

    stack_name = ctx.unique_name("sim2real-s3t-lc-")
    bucket_name = ctx.unique_name("sim2real-s3t-")
    namespace = ctx.unique_name("sim2real_ns_")
    template = (
        Path(__file__).parent / "deployments" / "s3tables-estate" / "template.json"
    ).read_text()
    state: dict[str, object] = {"stack_deleted": None}

    def _destroy() -> int:
        """Graded teardown: delete the stack and wait. Idempotent by STATE, not by structure."""
        if state["stack_deleted"] is not None:
            return int(state["stack_deleted"])
        cfn.delete_stack(StackName=stack_name)
        deadline = time.monotonic() + _STACK_DEADLINE_S
        while True:
            from botocore.exceptions import ClientError

            try:
                status = cfn.describe_stacks(StackName=stack_name)["Stacks"][0]["StackStatus"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ValidationError":
                    raise
                state["stack_deleted"] = 0
                return 0
            if status == "DELETE_COMPLETE":
                state["stack_deleted"] = 0
                return 0
            if status.endswith("_FAILED"):
                state["stack_deleted"] = 1
                return 1
            if time.monotonic() >= deadline:
                state["stack_deleted"] = 2
                return 2
            time.sleep(_STACK_POLL_S)

    def _destroy_net() -> None:
        """The on_cleanup slot: a stack that did not reach DELETE_COMPLETE raises."""
        result = _destroy()
        assert result == 0, (
            f"stack {stack_name!r} teardown ended in state {result} (1=failed, 2=timed out); "
            f"events: "
            f"{[(e['LogicalResourceId'], e['ResourceStatus'], e.get('ResourceStatusReason')) for e in cfn.describe_stack_events(StackName=stack_name)['StackEvents'][:5]]!r}"
        )

    def _drain_net() -> None:
        """Safety net for the task's own mutations, so a failed phase cannot block the destroy.

        LIFO pops this before `_destroy_net`, so on the happy path phase 4 has already removed the
        bucket: a `NotFoundException` here means 'nothing to drain', not a leak.
        """
        from botocore.exceptions import ClientError

        try:
            for table in _paginate(s3t, "list_tables", "tables", tableBucketARN=str(state["arn"])):
                s3t.delete_table(
                    tableBucketARN=str(state["arn"]),
                    namespace=table["namespace"][0],
                    name=table["name"],
                )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    # ---- phase 1/4 deploy ----------------------------------------------------
    with journal.phase("deploy"):
        ctx.on_cleanup(_destroy_net)  # registered BEFORE the apply it undoes
        cfn.create_stack(
            StackName=stack_name,
            TemplateBody=template,
            Parameters=[
                {"ParameterKey": "TableBucketName", "ParameterValue": bucket_name},
                {"ParameterKey": "NamespaceName", "ParameterValue": namespace},
            ],
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        _await_stack(cfn, stack_name, expect="CREATE_COMPLETE")
        outputs = {
            o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack_name)["Stacks"][0].get("Outputs", [])
        }
        assert set(outputs) == {"TableBucketARN", "NamespaceName"}, (
            f"the stack exported {sorted(outputs)!r}, expected the table bucket ARN and the "
            f"namespace name"
        )
        state["arn"] = outputs["TableBucketARN"]
        assert outputs["NamespaceName"] == namespace, (
            f"the stack exported namespace {outputs['NamespaceName']!r}, expected {namespace!r}"
        )
        assert s3t.get_table_bucket(tableBucketARN=outputs["TableBucketARN"])["name"] == (
            bucket_name
        ), (
            f"the deployed table bucket does not read back under {bucket_name!r} through the "
            f"s3tables API; CREATE_COMPLETE is not evidence that the resource functions"
        )
        deployed_namespaces = [
            n["namespace"]
            for n in _settle(
                lambda: _paginate(
                    s3t, "list_namespaces", "namespaces",
                    tableBucketARN=outputs["TableBucketARN"],
                ),
                1,
                "ListNamespaces on the freshly deployed estate",
            )
        ]
        assert deployed_namespaces == [[namespace]], (
            f"the deployed bucket holds namespaces {deployed_namespaces!r}, expected exactly "
            f"{[[namespace]]!r}"
        )
        assert _settle(
            lambda: _paginate(
                s3t, "list_tables", "tables", tableBucketARN=outputs["TableBucketARN"]
            ),
            0,
            "ListTables on the freshly deployed estate",
        ) == [], (
            "the freshly deployed estate already holds tables; the task's baseline is empty, so "
            "`solve` would be graded against someone else's state"
        )

    arn = str(state["arn"])
    with_sort = "user_events_with_sort_compaction"
    without = "user_events_without_compaction"
    prefix = urllib.parse.quote(arn, safe="")
    path = f"/v1/{prefix}/namespaces/{namespace}/tables/{with_sort}"

    # ---- phase 2/4 solve -----------------------------------------------------
    with journal.phase("solve"):
        ctx.on_cleanup(_drain_net)  # registered BEFORE the creates it undoes
        fired: list[str] = []

        s3t.create_table(
            tableBucketARN=arn, namespace=namespace, name=with_sort, format="ICEBERG",
            metadata=_Trajectory.SCHEMA, tags={"sim2real": CHECK},
        )
        fired.append("s3tables.CreateTable:with_sort")
        s3t.create_table(
            tableBucketARN=arn, namespace=namespace, name=without, format="ICEBERG",
            metadata=_Trajectory.SCHEMA, tags={"sim2real": CHECK},
        )
        fired.append("s3tables.CreateTable:without")

        status, loaded = _rest(ctx, "GET", path)
        fired.append("iceberg.LoadTable:with_sort")
        assert status == 200, (
            f"loading {with_sort!r} over the Iceberg REST catalog returned HTTP {status}: "
            f"{loaded!r}"
        )
        # The sort column's field id is DERIVED from the live metadata, never frozen.
        source_ids = [
            f["id"] for f in loaded["metadata"]["schemas"][0]["fields"]
            if f["name"] == _Trajectory.SORT_COLUMN
        ]
        assert len(source_ids) == 1, (
            f"expected exactly one column named {_Trajectory.SORT_COLUMN!r} in the loaded schema, "
            f"found {[f['name'] for f in loaded['metadata']['schemas'][0]['fields']]!r}"
        )

        status, committed = _rest(
            ctx,
            "POST",
            path,
            body={
                "identifier": {"namespace": [namespace], "name": with_sort},
                "requirements": [
                    {"type": "assert-table-uuid", "uuid": loaded["metadata"]["table-uuid"]}
                ],
                "updates": [
                    {
                        "action": "add-sort-order",
                        "sort-order": {
                            "order-id": 1,
                            "fields": [
                                {
                                    "source-id": source_ids[0],
                                    "transform": "identity",
                                    "direction": "asc",
                                    "null-order": "nulls-first",
                                }
                            ],
                        },
                    },
                    {"action": "set-default-sort-order", "sort-order-id": -1},
                ],
            },
        )
        fired.append("iceberg.UpdateTable:add-sort-order")
        assert status == 200, f"committing the sort order returned HTTP {status}: {committed!r}"

        status, reloaded = _rest(ctx, "GET", path)
        fired.append("iceberg.LoadTable:with_sort")
        assert status == 200, f"re-loading the table returned HTTP {status}: {reloaded!r}"
        default_order = [
            order for order in reloaded["metadata"]["sort-orders"]
            if order["order-id"] == reloaded["metadata"]["default-sort-order-id"]
        ]
        assert len(default_order) == 1, (
            f"the default sort order id {reloaded['metadata']['default-sort-order-id']!r} does not "
            f"resolve in {reloaded['metadata']['sort-orders']!r}"
        )
        assert default_order[0]["fields"] == [
            {
                "source-id": source_ids[0],
                "transform": "identity",
                "direction": "asc",
                "null-order": "nulls-first",
            }
        ], (
            f"the table's default sort order is {default_order[0]!r}; the task sorts ascending on "
            f"{_Trajectory.SORT_COLUMN!r}, which the live schema numbers {source_ids[0]}"
        )

        s3t.put_table_maintenance_configuration(
            tableBucketARN=arn, namespace=namespace, name=with_sort, type="icebergCompaction",
            value={"status": "enabled", "settings": {"icebergCompaction": {"strategy": "sort"}}},
        )
        fired.append("s3tables.PutTableMaintenanceConfiguration:with_sort")
        s3t.put_table_maintenance_configuration(
            tableBucketARN=arn, namespace=namespace, name=without, type="icebergCompaction",
            value={"status": "disabled"},
        )
        fired.append("s3tables.PutTableMaintenanceConfiguration:without")

        assert tuple(fired) == _Trajectory.OPS, (
            f"the trajectory fired {tuple(fired)!r}, the frozen sequence is {_Trajectory.OPS!r}"
        )

        # The task's own oracle, converted: four live-state criteria.
        bucket_rows = _settle(
            lambda: [
                b for b in _paginate(s3t, "list_table_buckets", "tableBuckets", prefix=bucket_name)
                if b["name"] == bucket_name
            ],
            1,
            f"ListTableBuckets filtered to prefix {bucket_name!r}",
        )
        assert len(bucket_rows) == 1, (
            f"ListTableBuckets filtered to {bucket_name!r} returned {bucket_rows!r}, expected the "
            f"one bucket the task reports"
        )
        listed = _settle(
            lambda: _paginate(s3t, "list_tables", "tables", tableBucketARN=arn),
            2,
            "ListTables after the trajectory created both tables",
        )
        assert sorted(t["name"] for t in listed) == sorted([with_sort, without]), (
            f"the bucket holds {sorted(t['name'] for t in listed)!r}, expected exactly "
            f"{sorted([with_sort, without])!r}"
        )
        assert len(listed) == 2, (
            f"the bucket holds {len(listed)} tables; the task creates exactly two and nothing else"
        )
        sorted_cfg = s3t.get_table_maintenance_configuration(
            tableBucketARN=arn, namespace=namespace, name=with_sort
        )["configuration"]["icebergCompaction"]
        plain_cfg = s3t.get_table_maintenance_configuration(
            tableBucketARN=arn, namespace=namespace, name=without
        )["configuration"]["icebergCompaction"]
        assert sorted_cfg["status"] == "enabled", (
            f"{with_sort!r} reports compaction status {sorted_cfg['status']!r}, expected 'enabled'"
        )
        assert sorted_cfg["settings"]["icebergCompaction"]["strategy"] == "sort", (
            f"{with_sort!r} reports strategy "
            f"{sorted_cfg['settings']['icebergCompaction']['strategy']!r}, expected 'sort'"
        )
        assert plain_cfg["status"] == "disabled", (
            f"{without!r} reports compaction status {plain_cfg['status']!r}, expected 'disabled'"
        )

    # ---- phase 3/4 cleanup ---------------------------------------------------
    # Load-bearing, not cosmetic: the namespace CloudFormation owns cannot be deleted while it
    # holds a table, so phase 4 reports DELETE_FAILED unless this phase empties it. The refusal is
    # asserted first so the dependency is proven rather than assumed.
    with journal.phase("cleanup"):
        blocked, blocked_message = _error(
            s3t.delete_namespace, tableBucketARN=arn, namespace=namespace
        )
        assert blocked == "BadRequestException", (
            f"deleting the namespace while it still holds the task's two tables was rejected with "
            f"{blocked!r}; real S3 Tables answers BadRequestException, which is what makes this "
            f"phase gate the destroy"
        )
        assert blocked_message == "The namespace that you tried to delete is not empty.", (
            blocked_message
        )
        for table in (with_sort, without):
            s3t.delete_table(tableBucketARN=arn, namespace=namespace, name=table)
        remaining = _settle(
            lambda: _paginate(s3t, "list_tables", "tables", tableBucketARN=arn),
            0,
            "ListTables after cleanup deleted both tables",
        )
        assert remaining == [], (
            f"after cleanup the bucket still holds {[t['name'] for t in remaining]!r}; the "
            f"namespace delete in phase 4 would fail"
        )
        assert [
            n["namespace"]
            for n in _settle(
                lambda: _paginate(s3t, "list_namespaces", "namespaces", tableBucketARN=arn),
                1,
                "ListNamespaces after cleanup",
            )
        ] == [[namespace]], (
            "cleanup removed the namespace the stack owns; only the task's own mutations are this "
            "phase's to undo"
        )

    # ---- phase 4/4 destroy ---------------------------------------------------
    with journal.phase("destroy"):
        assert _destroy() == 0, (
            f"stack {stack_name!r} did not reach DELETE_COMPLETE; the events were "
            f"{[(e['LogicalResourceId'], e['ResourceStatus'], e.get('ResourceStatusReason')) for e in cfn.describe_stack_events(StackName=stack_name)['StackEvents'][:5]]!r}"
        )
        gone, gone_message = _error(cfn.describe_stack_resources, StackName=stack_name)
        assert gone == "ValidationError", (
            f"describing the destroyed stack by NAME answered {gone!r}; CloudFormation guarantees "
            f"a deleted stack no longer describes its resources under its name, and that IS what "
            f"'the stack was destroyed' means"
        )
        assert gone_message == f"Stack with id {stack_name} does not exist", gone_message
        cfn.delete_stack(StackName=stack_name)  # a second destroy is a clean no-op


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
