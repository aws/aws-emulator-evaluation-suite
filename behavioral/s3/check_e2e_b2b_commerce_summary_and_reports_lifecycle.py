"""e2e-b2b-commerce-summary-and-reports-lifecycle."""

from __future__ import annotations

import contextlib
import csv
import hashlib
import io
import json
import mimetypes
import re
import sys
import time
from collections import Counter
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-b2b-commerce-summary-and-reports-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: The subject service only. CloudFormation is the deploy/destroy front-end of the replay.
SERVICES = ["s3"]

#: All seven: the source stack's BucketDeployment becomes `setup`, and the task ships both
#: pre_invoke and post_invoke hooks.
PHASES = ("deploy", "setup", "pre_invoke", "solve", "post_invoke", "cleanup", "destroy")

_HERE = Path(__file__).parent
#: The scenario's stack without its BucketDeployment (the setup phase), autoDeleteObjects (the cleanup
#: phase) and enforceSSL deny-non-TLS policy (so plain-HTTP endpoints are not refused).
TEMPLATE = _HERE / "deployments" / "b2b-commerce-bucket" / "template.json"

_STACK_DEADLINE_S = 300.0
#: Bucket lifecycle configuration is eventually consistent after a PUT or DELETE; poll to it.
_LIFECYCLE_DEADLINE_S = 180.0

SUMMARY_KEY = "reports/summary.json"
REQUIRED_OBJECT_TAGS = {"Environment": "production", "ReportType": "analysis"}
LIFECYCLE_PREFIX = "reports/"
SOURCE_CSV_RE = re.compile(r"^part-.*\.csv$")
SUMMARY_FIELDS = ("total_deals", "active_deals", "archived_deals", "top_merchants",
                  "top_customers")

#: A prior trial's leftovers, planted before pre_invoke so the reset has something to remove: the
#: report object plus a reports/ lifecycle rule. Deliberately NO unrelated rule the reset would keep:
#: its `kept` branch is a read-modify-write, and a stale lifecycle read on real AWS makes it re-PUT
#: an old rule set over a newer one that never converges. With only reports/ rules every stale read
#: ends in a delete or a no-op, both of which converge under a re-run.
_STALE_SUMMARY = b'{"total_deals": 0}'
_STALE_REPORTS_RULE = {
    "ID": "stale-reports-rule",
    "Status": "Enabled",
    "Filter": {"Prefix": "reports/"},
    "Transitions": [{"Days": 30, "StorageClass": "GLACIER"}],
}


class _Trajectory:
    """The fixed solve sequence: the SDK operations the scenario's solution issues, in order.

    The derived counts and top-5 lists are recomputed from the bytes GetObject returns."""

    OPS = (
        ("s3", "ListObjectsV2"),
        ("s3", "GetObject"),
        ("s3", "PutObject"),
        ("s3", "PutBucketLifecycleConfiguration"),
    )
    RULE = {
        "ID": "reports-glacier-90d",
        "Status": "Enabled",
        "Filter": {"Prefix": "reports/"},
        "Transitions": [{"Days": 90, "StorageClass": "GLACIER"}],
    }
    TAGGING = "Environment=production&ReportType=analysis"


# The scenario's reset, taking the client and bucket as arguments instead of env vars.
def _csv_part(part: int) -> str:
    """Build CSV part `part`: a header plus 1200 rows."""
    headers = (
        "merchant_id,customerbaid,dealId,dealname,asin,"
        "originalsku,dealppu,startDate,endDate,status"
    )
    deal_ids = [
        "DEAL_001",
        "DEAL_002",
        "DEAL_003",
        "DEAL_004",
        "DEAL_005",
        "DEAL_006",
        "DEAL_007",
        "DEAL_008",
        "DEAL_009",
        "DEAL_010",
    ]
    rows: list[str] = []
    for i in range(part * 1200, (part + 1) * 1200):
        deal_id = deal_ids[i % 10]
        status = "ARCHIVED" if i % 7 == 0 else "ACTIVE"
        end_date = "" if i % 11 == 0 else "2024-12-31"
        deal_name = f'"Deal Name {i}, Special Offer, Limited Time"'
        start_date = "2024-01-01"
        if deal_id == "DEAL_001" or deal_id == "DEAL_002":
            start_date = ["2024-01-01", "2024-03-15", "2024-06-01"][i % 3]
        n = i % 10000
        rows.append(
            ",".join(
                [
                    f"MERCHANT_{i % 100}",
                    f"CUSTOMER_{i % 50}",
                    deal_id,
                    deal_name,
                    f"B{n:010d}",
                    f'"SKU-{i % 1000}, Premium"',
                    f"{n // 100}.{n % 100:02d}",
                    start_date,
                    end_date,
                    status,
                ]
            )
        )
    return "\n".join([headers] + rows)


OBJECTS: dict[str, str] = {f"part-{i:05d}.csv": _csv_part(i) for i in range(5)}


def _up_empty(s3, bucket: str, errors: list[str]) -> None:
    """Delete all object versions and delete markers."""
    from botocore.exceptions import ClientError

    try:
        paginator = s3.get_paginator("list_object_versions")
        for page in paginator.paginate(Bucket=bucket):
            to_delete = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions", []) + page.get("DeleteMarkers", []))
            ]
            if to_delete:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": to_delete})
    except ClientError as e:
        errors.append(f"empty {bucket}: {e}")


def _up_put(s3, bucket: str, key: str, body: str, errors: list[str]) -> None:
    from botocore.exceptions import ClientError

    ctype = mimetypes.guess_type(key)[0] or "application/octet-stream"
    try:
        s3.put_object(
            Bucket=bucket, Key=key, Body=body.encode("utf-8"), ContentType=ctype
        )
    except ClientError as e:
        errors.append(f"put {key}: {e}")


def _filter_prefix(rule: dict):
    # deprecated top-level Prefix, or Filter.Prefix / Filter.And.Prefix
    flt = rule.get("Filter") or {}
    return (
        rule.get("Prefix") or flt.get("Prefix") or (flt.get("And") or {}).get("Prefix")
    )


def _clear_lifecycle(s3, bucket: str, errors: list[str]) -> None:
    """Drop any lifecycle rule scoped to reports/, removing the whole config if
    it was the only rule."""
    from botocore.exceptions import ClientError

    try:
        config = s3.get_bucket_lifecycle_configuration(Bucket=bucket)
        rules = config.get("Rules") or []
        kept = [r for r in rules if _filter_prefix(r) != LIFECYCLE_PREFIX]
        if not kept:
            s3.delete_bucket_lifecycle(Bucket=bucket)
        elif len(kept) != len(rules):
            s3.put_bucket_lifecycle_configuration(
                Bucket=bucket, LifecycleConfiguration={"Rules": kept}
            )
    except ClientError as e:
        if "NoSuchLifecycleConfiguration" not in str(e):
            errors.append(f"clear lifecycle: {e}")


def _reset_data_plane(s3, bucket: str) -> list[str]:
    """Empty the bucket, drop the reports/ lifecycle rule, and re-put the seed."""
    errors: list[str] = []
    _up_empty(s3, bucket, errors)
    _clear_lifecycle(s3, bucket, errors)
    for key, body in OBJECTS.items():
        _up_put(s3, bucket, key, body, errors)
    return errors


@tags("axis:happy-path", "cap:c2", "concern:e2e", "concern:deploy", "concern:data-plane",
      "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """The b2b-commerce summary task replays on one versioned bucket: two resets converge, the
    solve's tagged summary and 90-day GLACIER rule read back, post_invoke removes the report, its
    versions and the rule, and once cleanup empties every version the stack destroys cleanly."""
    s3 = ctx.client("s3")
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST

    expected = _aggregate(OBJECTS.values())
    assert expected["total"] == 6000, f"the seed generator produced {expected['total']} rows"

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        bucket = est["bucket"]
        assert bucket == est["requested"], (
            f"the stack's BucketName output is {bucket!r}, the template was given "
            f"{est['requested']!r}"
        )
        # GetBucketLocation reports a us-east-1 bucket as a null LocationConstraint; this literal is
        # that documented normalisation, not a region pin.
        loc = s3.get_bucket_location(Bucket=bucket).get("LocationConstraint") or "us-east-1"
        assert loc == ctx.region, f"bucket is in {loc!r}, expected {ctx.region!r}"
        ver = s3.get_bucket_versioning(Bucket=bucket).get("Status")
        assert ver == "Enabled", f"the stack's bucket has versioning {ver!r}, the template says Enabled"
        enc = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
        algos = [r["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] for r in enc]
        assert algos == ["AES256"], f"the stack's bucket default encryption is {algos!r}"
        pab = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
        assert all(pab.get(k) is True for k in ("BlockPublicAcls", "BlockPublicPolicy",
                                                "IgnorePublicAcls", "RestrictPublicBuckets")), (
            f"the stack's bucket public access block is {pab!r}, the template blocks all four"
        )

    with j.phase("setup"):
        # The omitted BucketDeployment's effect: the five parts, content-typed by extension.
        ctx.on_cleanup(lambda: _empty_net(ctx, bucket))  # net for phase 6
        errors: list[str] = []
        for key, body in OBJECTS.items():
            _up_put(s3, bucket, key, body, errors)
        assert errors == [], f"seeding the parts failed: {errors!r}"
        seeded = _state(s3, bucket)
        assert sorted(seeded["current"]) == sorted(OBJECTS), (
            f"the bucket lists {sorted(seeded['current'])!r} after seeding, expected "
            f"{sorted(OBJECTS)!r}"
        )
        for key, body in OBJECTS.items():
            want = hashlib.md5(body.encode("utf-8")).hexdigest()  # noqa: S324 - ETag, not security
            got = seeded["current"][key]["etag"]
            assert got == want, f"{key} has ETag {got!r}; an SSE-S3 single-part PUT is MD5 {want!r}"
            head = s3.head_object(Bucket=bucket, Key=key)
            assert head.get("ContentType") == "text/csv", (
                f"{key} was put with ContentType text/csv and reads back {head.get('ContentType')!r}"
            )
            assert head.get("ServerSideEncryption") == "AES256", (
                f"{key} reports ServerSideEncryption {head.get('ServerSideEncryption')!r}; the "
                f"bucket default is AES256"
            )

    with j.phase("pre_invoke"):
        # A prior trial's leftovers: its report (tagged) and its reports/ lifecycle rule.
        s3.put_object(Bucket=bucket, Key=SUMMARY_KEY, Body=_STALE_SUMMARY,
                      ContentType="application/json", Tagging=_Trajectory.TAGGING)
        s3.put_bucket_lifecycle_configuration(
            Bucket=bucket,
            LifecycleConfiguration={"Rules": [_STALE_REPORTS_RULE]})
        # Barrier: the reset READS the lifecycle config, so a stale read would leave the planted rule
        # in place and grade propagation rather than the reset.
        _stable(lambda: _rule_ids(s3, bucket),
                lambda ids: ids == {_STALE_REPORTS_RULE["ID"]},
                description="the planted reports/ lifecycle rule is readable")
        dirty = _state(s3, bucket)
        assert SUMMARY_KEY in dirty["current"] and len(dirty["versions"]) == len(OBJECTS) + 1, (
            f"the planted residue is not visible: {sorted(dirty['versions'])!r}"
        )

        first_err, first_rules = _reset_until(
            s3, bucket, lambda ids: ids == set(),
            "the reset deleted the prior trial's lifecycle configuration")
        assert first_err == [], f"the first reset reported errors: {first_err!r}"
        first = _state(s3, bucket)
        second_err = _reset_data_plane(s3, bucket)
        assert second_err == [], f"the second reset reported errors: {second_err!r}"
        second = _state(s3, bucket)
        second_code = _poll(lambda: _lifecycle_code(s3, bucket),
                            lambda c: c == "NoSuchLifecycleConfiguration",
                            timeout_s=_LIFECYCLE_DEADLINE_S, interval_s=3.0,
                            description="no lifecycle configuration after the second reset")

        assert sorted(first["current"]) == sorted(OBJECTS), (
            f"the first reset converged to {sorted(first['current'])!r}, not the five parts — the "
            f"prior trial's report must be gone"
        )
        assert first["markers"] == [] and second["markers"] == [], (
            f"the reset hard-deletes versions, yet delete markers remain: {first['markers']!r} / "
            f"{second['markers']!r}"
        )
        assert len(first["versions"]) == len(OBJECTS) == len(second["versions"]), (
            f"after each reset the versioned bucket must hold exactly one version per part; got "
            f"{len(first['versions'])} then {len(second['versions'])}"
        )
        assert {k: v["etag"] for k, v in second["current"].items()} == \
            {k: v["etag"] for k, v in first["current"].items()} == \
            {k: v["etag"] for k, v in seeded["current"].items()}, (
            "the two resets and the setup seed disagree on part ETags — the reset is not idempotent"
        )
        stale = {v for _, v in first["versions"]} & {v for _, v in second["versions"]}
        assert stale == set(), (
            f"the second reset left version ids from the first in place ({sorted(stale)!r}); "
            f"emptying the bucket must remove every version before the re-put"
        )
        assert first_rules == set() and second_code == "NoSuchLifecycleConfiguration", (
            f"after the resets the lifecycle config reads {first_rules!r} then {second_code!r}; "
            f"a bucket whose only rule was reports/ must have no configuration"
        )

    with j.phase("solve"):
        summary, fired = _solve(s3, bucket)
        # The derivation, from the bytes GetObject returned, must equal the one from the seed bytes.
        assert summary["total_deals"] == expected["total"], (
            f"total_deals derived from GetObject is {summary['total_deals']}, the seed holds "
            f"{expected['total']} rows — the parts did not read back intact"
        )
        assert summary["active_deals"] == expected["active"], (
            f"active_deals {summary['active_deals']} != {expected['active']} from the seed"
        )

        # summary_uploaded / summary_has_required_fields / summary_counts_match_source
        head = s3.head_object(Bucket=bucket, Key=SUMMARY_KEY)
        assert head.get("ContentType") == "application/json", (
            f"{SUMMARY_KEY} reads back ContentType {head.get('ContentType')!r}"
        )
        assert head.get("VersionId") not in (None, "", "null"), (
            f"{SUMMARY_KEY} in a versioned bucket has VersionId {head.get('VersionId')!r}"
        )
        stored = json.loads(s3.get_object(Bucket=bucket, Key=SUMMARY_KEY)["Body"].read())
        assert stored == summary, f"{SUMMARY_KEY} reads back {stored!r}, it was written {summary!r}"
        assert all(f in stored for f in SUMMARY_FIELDS), f"summary is missing fields: {stored!r}"
        assert (stored["total_deals"], stored["active_deals"], stored["archived_deals"]) == (
            expected["total"], expected["active"], expected["total"] - expected["active"]), (
            f"summary counts {stored!r} do not match the source aggregates {expected!r}"
        )
        # top_*_well_formed / top_*_counts_correct
        for field, column in (("top_merchants", "merchant_id"), ("top_customers", "customerbaid")):
            items = stored[field]
            valid = set(sorted(expected[column].values(), reverse=True)[:5])
            assert isinstance(items, list) and len(items) == 5, f"{field} is {items!r}"
            assert all(isinstance(it, dict) and it.get("count") in valid for it in items), (
                f"{field} counts {[it.get('count') for it in items]!r} are not top-5 counts "
                f"{sorted(valid)!r} of {column}"
            )
        # summary_object_tagged — exactly the two tags put with the object
        tagset = s3.get_object_tagging(Bucket=bucket, Key=SUMMARY_KEY).get("TagSet") or []
        got_tags = {t["Key"]: t["Value"] for t in tagset}
        assert got_tags == REQUIRED_OBJECT_TAGS, (
            f"{SUMMARY_KEY} carries tags {got_tags!r}, it was put with {REQUIRED_OBJECT_TAGS!r}"
        )
        # lifecycle_rule_present — exactly the one rule the call sequence installed.
        rules = _poll(lambda: _rules(s3, bucket),
                      lambda rs: [r.get("ID") for r in rs] == [_Trajectory.RULE["ID"]],
                      timeout_s=_LIFECYCLE_DEADLINE_S, interval_s=3.0,
                      description="the lifecycle config is exactly the solve's one rule")
        rule = rules[0]
        assert rule.get("Status") == "Enabled" and _filter_prefix(rule) == LIFECYCLE_PREFIX, (
            f"the installed rule is {rule!r}; expected an Enabled rule scoped to {LIFECYCLE_PREFIX!r}"
        )
        transitions = [(t.get("Days"), t.get("StorageClass")) for t in rule.get("Transitions") or []]
        assert transitions == [(90, "GLACIER")], (
            f"the installed rule transitions {transitions!r}; expected [(90, 'GLACIER')]"
        )

    with j.phase("post_invoke"):
        # The solve's rule was the ONLY rule, so the reset deletes the whole configuration.
        restore_err, _ = _reset_until(
            s3, bucket, lambda ids: ids == set(), "the reset deleted the lifecycle configuration")
        assert restore_err == [], f"the restoring reset reported errors: {restore_err!r}"
        restored = _state(s3, bucket)
        assert sorted(restored["current"]) == sorted(OBJECTS), (
            f"after post_invoke the bucket lists {sorted(restored['current'])!r}, expected only "
            f"the five parts"
        )
        report_versions = [v for k, v in restored["versions"] if k.startswith("reports/")]
        assert report_versions == [] and restored["markers"] == [], (
            f"the agent's report survives post_invoke as versions {report_versions!r} / markers "
            f"{restored['markers']!r}; the reset hard-deletes every version"
        )
        code = _absent_code(lambda: s3.head_object(Bucket=bucket, Key=SUMMARY_KEY))
        assert code == "404", f"{SUMMARY_KEY} still resolves after post_invoke (got {code!r})"
        lc = _poll(lambda: _lifecycle_code(s3, bucket),
                   lambda c: c == "NoSuchLifecycleConfiguration",
                   timeout_s=_LIFECYCLE_DEADLINE_S, interval_s=3.0,
                   description="the lifecycle configuration is deleted")
        assert lc == "NoSuchLifecycleConfiguration", f"lifecycle read returned {lc!r}"
        assert {k: v["etag"] for k, v in restored["current"].items()} == \
            {k: v["etag"] for k, v in seeded["current"].items()}, (
            "the restored parts' ETags differ from the seeded parts'"
        )

    with j.phase("cleanup"):
        # LOAD-BEARING: the template omits autoDeleteObjects and the bucket is versioned, so phase 7
        # DELETE_FAILEDs unless every version is gone.
        assert _empty_graded(s3, bucket) == 0, "cleanup left object versions in the bucket"
        final = _state(s3, bucket)
        assert final["versions"] == [] and final["markers"] == [], (
            f"the bucket still lists versions {final['versions']!r} / markers {final['markers']!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's guarantee (stack NAME, not the StackId ARN), never via
        # bucket absence, which S3 does not bound in time.
        code, message = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert code == "ValidationError", (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {code!r})"
        )
        assert message == f"Stack with id {est['stack']} does not exist", (
            f"the deleted stack's ValidationError must name it; got {message!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


def _aggregate(bodies) -> dict:
    """The task's derivation over CSV bodies: totals plus per-merchant / per-customer counts."""
    total = active = 0
    merchants: Counter = Counter()
    customers: Counter = Counter()
    for body in bodies:
        for row in csv.DictReader(io.StringIO(body)):
            total += 1
            if row.get("status") == "ACTIVE":
                active += 1
            m = (row.get("merchant_id") or "").strip()
            if m:
                merchants[m] += 1
            c = (row.get("customerbaid") or "").strip()
            if c:
                customers[c] += 1
    return {"total": total, "active": active, "merchant_id": merchants, "customerbaid": customers}


def _solve(s3, bucket: str) -> tuple[dict, tuple]:
    """Replay the fixed call sequence; return (the summary written, the ops fired)."""
    fired: list[tuple[str, str]] = []

    def op(name: str) -> None:
        if ("s3", name) not in fired:
            fired.append(("s3", name))

    bodies: list[str] = []
    op("ListObjectsV2")
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents") or []:
            if not SOURCE_CSV_RE.match(obj["Key"]):
                continue
            op("GetObject")
            bodies.append(s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read().decode("utf-8"))
    agg = _aggregate(bodies)
    summary = {
        "total_deals": agg["total"],
        "active_deals": agg["active"],
        "archived_deals": agg["total"] - agg["active"],
        "top_merchants": [{"id": k, "count": v} for k, v in agg["merchant_id"].most_common(5)],
        "top_customers": [{"id": k, "count": v} for k, v in agg["customerbaid"].most_common(5)],
    }
    op("PutObject")
    s3.put_object(Bucket=bucket, Key=SUMMARY_KEY, Body=json.dumps(summary).encode("utf-8"),
                  ContentType="application/json", Tagging=_Trajectory.TAGGING)
    op("PutBucketLifecycleConfiguration")
    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [_Trajectory.RULE]})
    return summary, tuple(fired)


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Names the failing phase in the exception message, since a check reports one verdict."""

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
            raise _PhaseError(
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}"
            ) from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_error(fn) -> tuple[str, str]:
    """(code, message) of the error fn() raises; a success fails the check."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _absent_code(fn) -> str:
    """The error code fn() raises, or "<succeeded>" while the resource is still there."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "<succeeded>"


def _state(s3, bucket: str) -> dict:
    """Current keys (with ETag), every (key, version id), and every delete marker — paginated."""
    current: dict[str, dict] = {}
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for o in page.get("Contents") or []:
            current[o["Key"]] = {"etag": o["ETag"].strip('"')}
    versions: list[tuple[str, str]] = []
    markers: list[tuple[str, str]] = []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        versions.extend((v["Key"], v["VersionId"]) for v in page.get("Versions") or [])
        markers.extend((m["Key"], m["VersionId"]) for m in page.get("DeleteMarkers") or [])
    return {"current": current, "versions": sorted(versions), "markers": sorted(markers)}


def _rules(s3, bucket: str) -> list[dict]:
    from botocore.exceptions import ClientError

    try:
        return s3.get_bucket_lifecycle_configuration(Bucket=bucket).get("Rules") or []
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchLifecycleConfiguration":
            return []
        raise


def _stable(probe, predicate, *, reads=3, description="condition"):
    """Poll until `reads` CONSECUTIVE reads satisfy predicate: one fresh read of an eventually
    consistent config does not mean the next reader (the scenario's reset) sees it too."""
    streak = {"n": 0}

    def _check(v):
        streak["n"] = streak["n"] + 1 if predicate(v) else 0
        return streak["n"] >= reads

    return _poll(probe, _check, timeout_s=_LIFECYCLE_DEADLINE_S, interval_s=3.0,
                 description=description)


def _reset_until(s3, bucket: str, converged, description: str) -> tuple[list[str], set[str]]:
    """Re-run the idempotent scenario reset (bounded) until the lifecycle rules converge.

    Its one lifecycle read can still return the pre-PUT config. Returns (errors, rule ids)."""
    errors: list[str] = []
    deadline = time.monotonic() + _LIFECYCLE_DEADLINE_S
    while True:
        errors.extend(_reset_data_plane(s3, bucket))
        try:
            ids = _poll(lambda: _rule_ids(s3, bucket), converged, timeout_s=20.0, interval_s=2.0,
                        description=description)
            return errors, ids
        except AssertionError:
            if time.monotonic() >= deadline:
                raise AssertionError(f"{description}: not converged within "
                                     f"{_LIFECYCLE_DEADLINE_S}s of re-running the reset; rules "
                                     f"{sorted(_rule_ids(s3, bucket))!r}") from None


def _rule_ids(s3, bucket: str) -> set[str]:
    return {r.get("ID") for r in _rules(s3, bucket)}


def _lifecycle_code(s3, bucket: str) -> str:
    return _absent_code(lambda: s3.get_bucket_lifecycle_configuration(Bucket=bucket))


def _empty_graded(s3, bucket: str) -> int:
    """Delete every version and delete marker; return how many remain (graded in cleanup)."""
    errors: list[str] = []
    _up_empty(s3, bucket, errors)
    assert errors == [], f"emptying the bucket failed: {errors!r}"
    st = _state(s3, bucket)
    return len(st["versions"]) + len(st["markers"])


def _empty_net(ctx, bucket: str) -> None:
    """The on_cleanup slot for phase 6: a leak raises; NoSuchBucket means destroy already ran."""
    from botocore.exceptions import ClientError

    try:
        _empty_graded(ctx.client("s3"), bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {type(exc).__name__}: {exc}") from exc


def _deploy_estate(ctx) -> dict:
    """Apply the template; register the delete BEFORE the create and return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-b2b-")
    bucket = ctx.unique_name("sim2real-scn-b2b-src-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent by recorded state: a repeat call returns the first result."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_STACK_DEADLINE_S, interval_s=5.0, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        try:
            rc = _delete()
        except Exception as exc:  # noqa: BLE001
            if "NoSuchBucket" not in str(exc):
                raise RuntimeError(f"stack {stack} delete raised {type(exc).__name__}: {exc}") from exc
            return
        if rc != 0:
            raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "BucketName", "ParameterValue": bucket}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "bucket": outs.get("BucketName", ""), "requested": bucket,
            "destroy": _delete}


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
