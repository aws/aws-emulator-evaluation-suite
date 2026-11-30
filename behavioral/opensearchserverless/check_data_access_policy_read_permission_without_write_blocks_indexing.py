"""data-access-policy-read-permission-without-write-blocks-indexing."""
from __future__ import annotations

import hashlib
import json
import time
import urllib.error
import urllib.request

from behavioral_harness import tags
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import ReadOnlyCredentials
from botocore.exceptions import ClientError

CHECK = "data-access-policy-read-permission-without-write-blocks-indexing"
GROUP = "permission-boundary"
SERVICES = ["opensearchserverless"]

# AWS behaviors this check relies on:
#
#   IAM permission. A data access policy alone cannot reach the aoss data plane
#   (developerguide/serverless-data-access.html, "Data access policies versus IAM policies"): the
#   signing principal also needs the IAM identity permission `aoss:APIAccessAll`. The check signs
#   with a dedicated in-check role carrying that permission, with the role ARN (never the STS
#   session ARN) as the data access policy Principal. `aoss:DashboardsAccessAll` is not needed.
#
#   `x-amz-content-sha256`. aoss refuses every body-bearing signed request with the same generic
#   front-door 403 a missing IAM grant produces unless the request carries this header (the
#   payload's own sha256 hex digest); `_signed` adds it.
#
#   GET-by-id is not realtime on aoss: the first read of a just-written document can return
#   `found: false`, so every read that must observe a write is a bounded poll
#   (`_READ_CONSISTENCY_BUDGET_S`, 60s/2s), never a single GET.
#
#   Revocation is detected on a throwaway id ("revoke-probe"): every write during the
#   not-yet-propagated window is a REAL write, so polling with "blocked" itself could create it.
#   Revoke propagation across the collection's backend is not atomic (one 403 on the probe can be
#   followed by a 201 on another id), so 3 CONSECUTIVE 403s (`_poll_stable`) are required.
#
#   Transient data-plane failures are retried narrowly: `_retry_transient` for a bare HTTP 503
#   `{"raw": "DNS resolution failure"}`, and a bounded retry inside `_signed` for a raw socket
#   `TimeoutError` mid-body-read.
#
#   The permission-to-operation map ("Supported operations and plugins in Amazon OpenSearch
#   Serverless", serverless-genref.html): aoss:WriteDocument -> PUT <index>/_doc/<id>;
#   aoss:ReadDocument -> GET <index>/_doc/<id>, GET/POST <index>/_search; aoss:DescribeIndex ->
#   GET <index>/_mapping. The refusal status for a withheld permission is 403. UpdateAccessPolicy
#   REPLACES the policy document, so removing a Permission entry really withdraws it.

# ===== helpers =====

# A dp:endpoint FAIL marker: a detail containing it reports "no listener behind the published
# endpoint" as a failed check rather than as a connection error.
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"
STATE_MARKER = "TARGET_STATE_UNIMPLEMENTED"

_ACTIVE_BUDGET_S = 300.0
_GRANT_BUDGET_S = 180.0
_REVOKE_FLOOR_S = 90.0
_REVOKE_CEILING_S = 180.0
_ASSUME_BUDGET_S = 90.0
_REQUEST_TIMEOUT_S = 25
_DELETE_BUDGET_S = 180.0
#: GET-by-id on aoss is not realtime relative to the write that created the document (see the
#: module header).
#: Any read that must observe a write it just made is a bounded poll on this budget, never a single GET.
_READ_CONSISTENCY_BUDGET_S = 60.0

_FULL_INDEX_PERMISSIONS = [
    "aoss:CreateIndex",
    "aoss:DescribeIndex",
    "aoss:UpdateIndex",
    "aoss:DeleteIndex",
    "aoss:ReadDocument",
    "aoss:WriteDocument",
]
_READ_ONLY_INDEX_PERMISSIONS = ["aoss:ReadDocument"]

#: Codes AssumeRole answers with while a freshly created role's trust policy propagates.
_ASSUME_TRANSIENT_CODES = ("AccessDenied", "MalformedPolicyDocument", "InvalidClientTokenId")


def _aoss_name(ctx, prefix: str, maxlen: int = 32) -> str:
    """A name matching aoss's ``^[a-z][a-z0-9-]+$`` within ``maxlen`` (policy 32, collection 64)."""
    raw = ctx.unique_name(prefix).lower()
    kept = "".join(ch if (ch.isalpha() and ch.isascii()) or ch.isdigit() or ch == "-" else "-"
                   for ch in raw)
    while "--" in kept:
        kept = kept.replace("--", "-")
    kept = kept.strip("-")
    if not kept or not kept[0].isalpha():
        kept = "a" + kept
    return kept[:maxlen].rstrip("-")


def _create_assumable_role(ctx) -> str:
    """A role this account's own principals may assume, carrying `aoss:APIAccessAll` -- the IAM
    identity-side gate onto the aoss data plane, independent of the resource-side data access policy
    tested below. `aoss:DashboardsAccessAll` is a separate, independent permission that only gates
    browser access to Dashboards; it is not needed for raw signed HTTP calls and is not
    granted here. Created in-check and idempotently so the check works against an account that has
    nothing.
    """
    iam = ctx.client("iam")
    account = ctx.client("sts").get_caller_identity()["Account"]
    role_name = ctx.unique_name("sim2real-aoss-perm-role-")
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    })
    ctx.on_cleanup(lambda: _delete_role(ctx, role_name))
    iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=trust,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="aoss-api-access",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "aoss:APIAccessAll", "Resource": "*"}
            ],
        }),
    )
    return iam.get_role(RoleName=role_name)["Role"]["Arn"]


def _delete_role(ctx, role_name: str) -> None:
    iam = ctx.client("iam")
    for call in (
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="aoss-api-access"),
        lambda: iam.delete_role(RoleName=role_name),
    ):
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("NoSuchEntity", "NoSuchEntityException"):
                raise


def _assume(ctx, role_arn: str) -> ReadOnlyCredentials:
    """AssumeRole with a bounded retry over the trust policy's propagation, then frozen credentials
    for the session -- never the runner's own ambient identity, which is confirmed (see module
    docstring) to lack the IAM-side permission the aoss data plane requires.
    """
    sts = ctx.client("sts")

    def _try():
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-aoss-perm")
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in _ASSUME_TRANSIENT_CODES:
                return {"pending": code}
            raise

    assumed = _poll_until(
        _try,
        lambda r: "Credentials" in r,
        budget_s=_ASSUME_BUDGET_S,
        reason=f"AssumeRole on {role_arn} to succeed once the trust policy has propagated",
        interval_s=5.0,
    )
    creds = assumed["Credentials"]
    return ReadOnlyCredentials(creds["AccessKeyId"], creds["SecretAccessKey"], creds["SessionToken"])


def _signed(creds, ctx, method, url, *, body=None, _retries=3):
    """SigV4-signed ('aoss') HTTPS request to the collection endpoint -> ``(status, parsed_json)``.

    Retries a bare socket read timeout up to ``_retries`` times: observed once against this real
    endpoint mid-body-read (a raw ``TimeoutError`` from ``ssl.py``, not wrapped in ``URLError`` by
    urllib and so not a signal about the collection's own state) across dozens of signed calls over
    a multi-minute run. Every other exception is unretried and raised as before.
    """
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    if data is not None:
        headers["x-amz-content-sha256"] = hashlib.sha256(data).hexdigest()
    aws_req = AWSRequest(method=method, url=url, data=data, headers=headers)
    SigV4Auth(creds, "aoss", ctx.region).add_auth(aws_req)
    target, route = ctx.endpoint_route(url)
    req = urllib.request.Request(target, data=data, method=method, headers={**dict(aws_req.headers), **route})
    for attempt in range(_retries):
        try:
            with urllib.request.urlopen(req, timeout=_REQUEST_TIMEOUT_S) as resp:
                text = resp.read().decode()
                return resp.status, (json.loads(text) if text else {})
        except urllib.error.HTTPError as exc:
            text = exc.read().decode(errors="replace")
            try:
                return exc.code, json.loads(text)
            except ValueError:
                return exc.code, {"raw": text}
        except urllib.error.URLError as exc:
            raise AssertionError(
                f"{DATAPLANE_MARKER}: the target published a collection endpoint at {url} but "
                f"nothing answered a signed {method} there ({exc})"
            ) from exc
        except TimeoutError:
            if attempt == _retries - 1:
                raise
            time.sleep(2.0)


def _access_policy_document(coll_name: str, role_arn: str, index_permissions: list[str]) -> str:
    return json.dumps([
        {
            "Rules": [
                {
                    "ResourceType": "collection",
                    "Resource": [f"collection/{coll_name}"],
                    "Permission": ["aoss:CreateCollectionItems", "aoss:DescribeCollectionItems"],
                },
                {
                    "ResourceType": "index",
                    "Resource": [f"index/{coll_name}/*"],
                    "Permission": list(index_permissions),
                },
            ],
            "Principal": [role_arn],
        }
    ])


def _set_index_permissions(ctx, dap_name: str, coll_name: str, role_arn: str, permissions: list[str]) -> None:
    """Replace the data access policy document, carrying the current policyVersion so the optimistic
    lock is honoured rather than bypassed."""
    osc = ctx.client("opensearchserverless")
    version = osc.get_access_policy(type="data", name=dap_name)["accessPolicyDetail"]["policyVersion"]
    osc.update_access_policy(
        type="data",
        name=dap_name,
        policyVersion=version,
        policy=_access_policy_document(coll_name, role_arn, permissions),
    )


def _delete_policy(ctx, kind: str, policy_type: str, name: str) -> None:
    osc = ctx.client("opensearchserverless")
    fn = osc.delete_security_policy if kind == "security" else osc.delete_access_policy
    try:
        fn(type=policy_type, name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _delete_collection_when_stable(ctx, coll_id, timeout_s: float = _DELETE_BUDGET_S) -> None:
    """Teardown. DeleteCollection is refused while CREATING, so retry until accepted or already
    gone, and RAISE on exhaustion so a leak is reported rather than hidden."""
    if not coll_id:
        return
    osc = ctx.client("opensearchserverless")
    deadline = time.monotonic() + timeout_s
    last = ""
    while time.monotonic() < deadline:
        try:
            osc.delete_collection(id=coll_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException":
                raise
            last = code
        time.sleep(5.0)
    raise AssertionError(
        f"collection {coll_id} could not be deleted within {timeout_s}s (last {last!r}); it is "
        "LEAKED and still billing OCUs"
    )


def _create_collection(ctx, coll_name: str) -> str:
    """Create-or-adopt a SEARCH collection with an inline AWS-owned key, tagged for cleanup."""
    osc = ctx.client("opensearchserverless")
    holder: dict[str, str] = {}
    ctx.on_cleanup(lambda: _delete_collection_when_stable(ctx, holder.get("id")))
    try:
        detail = osc.create_collection(
            name=coll_name,
            type="SEARCH",
            encryptionConfig={"aWSOwnedKey": True},
            tags=[{"key": "sim2real", "value": CHECK}],
        )["createCollectionDetail"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ConflictException":
            raise
        found = osc.batch_get_collection(names=[coll_name])["collectionDetails"]
        assert found, (
            f"CreateCollection said ConflictException for {coll_name!r} but BatchGetCollection "
            "returns nothing under that name"
        )
        detail = found[0]
    holder["id"] = detail["id"]
    return detail["id"]


def _wait_collection_active(ctx, coll_id: str, timeout_s: float = _ACTIVE_BUDGET_S) -> dict:
    osc = ctx.client("opensearchserverless")
    deadline = time.monotonic() + timeout_s
    last: dict = {}
    while time.monotonic() < deadline:
        details = osc.batch_get_collection(ids=[coll_id])["collectionDetails"]
        if details:
            last = details[0]
            if last["status"] == "ACTIVE":
                return last
            if last["status"] in ("FAILED", "UPDATE_FAILED"):
                raise AssertionError(
                    f"collection {coll_id} entered {last['status']}: {last.get('failureMessage')!r}"
                )
        time.sleep(5.0)
    raise AssertionError(
        f"{STATE_MARKER}: collection {coll_id} never reached ACTIVE within {timeout_s}s (last "
        f"status {last.get('status')!r})"
    )


def _poll_stable(probe, accept, *, budget_s: float, reason: str, interval_s: float = 5.0, stable_for: int = 3):
    """Like ``_poll_until``, but requires ``stable_for`` CONSECUTIVE accepted observations before
    returning -- it matters here: revoke enforcement across an aoss collection's
    backend fleet is not atomic, so a single observed 403 on one request does not mean a DIFFERENT
    request moments later also sees the revoked state (measured: a throwaway probe id got 403, and
    the very next write to a different id still got 201 'created'). Any rejection resets the streak,
    so a target that flaps back to permissive never satisfies this."""
    deadline = time.monotonic() + budget_s
    last = None
    streak = 0
    while time.monotonic() < deadline:
        last = probe()
        streak = streak + 1 if accept(last) else 0
        if streak >= stable_for:
            return last
        time.sleep(interval_s)
    raise AssertionError(
        f"{reason} did not stabilise over {stable_for} consecutive checks within {budget_s:.0f}s; "
        f"last observation {last!r}"
    )


def _poll_until(probe, accept, *, budget_s: float, reason: str, interval_s: float = 5.0):
    """Bounded retry with a stated reason. RAISES on timeout -- never returns its last value, which
    would let a target that never converged satisfy the caller's next assertion."""
    deadline = time.monotonic() + budget_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if accept(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{reason} did not happen within {budget_s:.0f}s; last observation {last!r}")


def _retry_transient(probe, *, budget_s: float = 30.0, interval_s: float = 3.0):
    """Retry ONLY a bare HTTP 503 -- observed twice against real aoss data-plane endpoints as a
    transient ``{"raw": "DNS resolution failure"}`` unrelated to this check's own state, on calls
    that were never asserted to produce a 503. Any other status is returned immediately and judged
    by the caller's own assert, so this never masks a real result -- it only survives AWS's own
    infra blips.
    """
    deadline = time.monotonic() + budget_s
    last = probe()
    while time.monotonic() < deadline:
        if last[0] != 503:
            return last
        time.sleep(interval_s)
        last = probe()
    return last


# ===== end helpers =====


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "net:private", "plane:data",
      "resource:account-singleton:aoss-vpc-endpoint")
def run(ctx) -> None:
    """A data access policy is enforced PER PERMISSION on one index: with only ``aoss:ReadDocument``
    the signed principal can read and search, while the document PUT and ``GET /<index>/_mapping``
    are refused and the refused write never lands; restoring the full list makes all three succeed.
    """
    coll_name = _aoss_name(ctx, "sim2real-aoss-perm-", maxlen=64)
    osc = ctx.client("opensearchserverless")

    vpce_id = _private_vpc_endpoint(ctx)
    role_arn = _create_assumable_role(ctx)
    creds = _assume(ctx, role_arn)

    net_name = _aoss_name(ctx, "sim2real-aoss-net-")
    osc.create_security_policy(
        type="network",
        name=net_name,
        policy=json.dumps([
            {
                "Rules": [{"ResourceType": "collection", "Resource": [f"collection/{coll_name}"]}],
                "AllowFromPublic": False,
                "SourceVPCEs": [vpce_id],
            }
        ]),
    )
    ctx.on_cleanup(lambda: _delete_policy(ctx, "security", "network", net_name))

    dap_name = _aoss_name(ctx, "sim2real-aoss-dap-")
    osc.create_access_policy(
        type="data",
        name=dap_name,
        policy=_access_policy_document(coll_name, role_arn, _FULL_INDEX_PERMISSIONS),
    )
    ctx.on_cleanup(lambda: _delete_policy(ctx, "access", "data", dap_name))

    coll_id = _create_collection(ctx, coll_name)
    active = _wait_collection_active(ctx, coll_id)
    endpoint = active.get("collectionEndpoint")
    assert not (p := ctx.published_url_mismatch(endpoint, labels=("aoss",))), p
    base = endpoint.rstrip("/")
    index = "sim2real-perm"

    # --- Measure the GRANT propagation latency L on this exact wiring, in this run. Every later
    # window is calibrated on L, not on a guessed constant. Authorising via a document WRITE (which
    # auto-creates the index) rather than an explicit index-creation PUT: on AWS an
    # explicit ``PUT /<index>`` carrying only a ``mappings`` body was refused for the full grant
    # budget under an otherwise-identical policy and role, while this document write is authorised.
    grant_started = time.monotonic()
    seed_write = _poll_until(
        lambda: _signed(creds, ctx, "PUT", f"{base}/{index}/_doc/seed", body={"field": "seeded"}),
        lambda r: r[0] in (200, 201),
        budget_s=_GRANT_BUDGET_S,
        reason=(
            f"{DATAPLANE_MARKER}: PUT /{index}/_doc/seed authorised by the freshly created data "
            "access policy"
        ),
    )
    grant_latency_s = time.monotonic() - grant_started

    # --- BASELINE: all three operations work under the full permission list.
    assert seed_write[0] in (200, 201), (
        f"expected the seed write PUT /{index}/_doc/seed to be accepted (200/201) under the full "
        f"permission list, got HTTP {seed_write[0]}: {seed_write[1]!r}"
    )
    status, seed = _poll_until(
        lambda: _signed(creds, ctx, "GET", f"{base}/{index}/_doc/seed"),
        lambda r: r[0] == 200 and r[1].get("_source", {}).get("field") == "seeded",
        budget_s=_READ_CONSISTENCY_BUDGET_S,
        reason=f"GET /{index}/_doc/seed to observe the write it just made (aoss's GET-by-id is not realtime)",
        interval_s=2.0,
    )
    assert status == 200 and seed.get("_source", {}).get("field") == "seeded", (
        f"expected GET /{index}/_doc/seed to return 200 with _source.field == 'seeded', got HTTP "
        f"{status}: {seed!r}"
    )
    status, mapping = _poll_until(
        lambda: _signed(creds, ctx, "GET", f"{base}/{index}/_mapping"),
        lambda r: r[0] == 200 and index in r[1],
        budget_s=_READ_CONSISTENCY_BUDGET_S,
        reason=f"GET /{index}/_mapping to observe the index the seed write just auto-created",
        interval_s=2.0,
    )
    assert status == 200, (
        f"expected GET /{index}/_mapping to return 200 under aoss:DescribeIndex, got HTTP {status}: "
        f"{mapping!r}"
    )
    assert index in mapping, (
        f"expected the _mapping response to be keyed by the index name {index!r}, got keys "
        f"{sorted(mapping)!r}"
    )

    # --- BREAK EXACTLY ONE THING: narrow the index rule to aoss:ReadDocument only. Nothing else
    # about the collection, the network policy, the principal or the index changes.
    _set_index_permissions(ctx, dap_name, coll_name, role_arn, _READ_ONLY_INDEX_PERMISSIONS)
    revoke_budget_s = min(max(3.0 * grant_latency_s, _REVOKE_FLOOR_S), _REVOKE_CEILING_S) + 15.0
    # Detecting WHEN the revoke has propagated means repeatedly attempting the SAME write this
    # check ultimately cares about ("blocked"), and every attempt that lands during the
    # not-yet-propagated window is a REAL write with a REAL _version. On AWS this
    # is unavoidable and NOT bounded by watching a different id first: revoke enforcement is not
    # atomic across the collection's backend fleet, so even several consecutive 403s on a
    # throwaway probe did not mean "blocked" itself would also see the revoked state on its very
    # next attempt (measured: probe stable at 403 x3, "blocked" still got HTTP 201 immediately
    # after). So instead of assuming a stable state exists, track the LAST version that actually
    # landed here, so EFFECT ABSENT below can assert the refused attempt specifically did not
    # advance it further -- true regardless of how many earlier attempts got through.
    last_landed_version = None
    write_refusal = None
    deadline = time.monotonic() + revoke_budget_s
    while time.monotonic() < deadline:
        write_refusal = _signed(creds, ctx, "PUT", f"{base}/{index}/_doc/blocked", body={"field": "blocked"})
        if write_refusal[0] in (200, 201):
            last_landed_version = write_refusal[1].get("_version")
        elif write_refusal[0] == 403:
            break
        time.sleep(3.0)
    else:
        raise AssertionError(
            f"the withdrawal of aoss:WriteDocument did not happen within {revoke_budget_s:.0f}s "
            f"(grant latency measured at {grant_latency_s:.1f}s on this wiring); last observation "
            f"{write_refusal!r}"
        )
    assert write_refusal[0] == 403, (
        f"expected HTTP 403 for PUT /{index}/_doc/blocked once aoss:WriteDocument was withdrawn, "
        f"got HTTP {write_refusal[0]}: {write_refusal[1]!r}"
    )

    # --- SECOND INDEPENDENT OBSERVABLE: aoss:DescribeIndex was withdrawn in the same edit, so the
    # mapping read must ALSO be refused. A target with one all-or-nothing membership bit cannot make
    # this refusal and the read below both true. GET has no side effect, so (unlike the write above)
    # requiring several consecutive refusals on this SAME operation is a sound stability signal.
    status, mapping_refused = _poll_stable(
        lambda: _signed(creds, ctx, "GET", f"{base}/{index}/_mapping"),
        lambda r: r[0] == 403,
        budget_s=revoke_budget_s,
        interval_s=3.0,
        reason="the withdrawal of aoss:DescribeIndex to take effect",
    )
    assert status == 403, (
        f"expected HTTP 403 for GET /{index}/_mapping once aoss:DescribeIndex was withdrawn, got "
        f"HTTP {status}: {mapping_refused!r}"
    )

    # --- THE READ MUST SURVIVE. This is what makes the check about GRANULARITY rather than about
    # revocation: aoss:ReadDocument was never withdrawn, so both read operations still answer.
    # Retries only a transient 503 ("DNS resolution failure", observed against real aoss endpoints
    # independent of anything this check does) -- any other status returns immediately and is
    # judged by the assert below, never masked.
    status, still = _retry_transient(lambda: _signed(creds, ctx, "GET", f"{base}/{index}/_doc/seed"))
    assert status == 200 and still.get("_source", {}).get("field") == "seeded", (
        f"expected GET /{index}/_doc/seed to KEEP returning 200 with _source.field == 'seeded' "
        f"under a read-only policy, got HTTP {status}: {still!r} -- the narrowing revoked more than "
        "the two permissions that were removed"
    )
    status, searched = _retry_transient(lambda: _signed(
        creds, ctx, "POST", f"{base}/{index}/_search", body={"query": {"match_all": {}}},
    ))
    assert status == 200, (
        f"expected POST /{index}/_search to KEEP returning 200 under aoss:ReadDocument, got HTTP "
        f"{status}: {searched!r}"
    )

    # --- EFFECT ABSENT: the refused write did not advance the document beyond whatever the last
    # write that actually landed (if any) produced -- provable via _version regardless of how many
    # earlier attempts got through during propagation lag above.
    status, current = _retry_transient(lambda: _signed(creds, ctx, "GET", f"{base}/{index}/_doc/blocked"))
    if last_landed_version is None:
        assert status == 404 and current.get("found") is False, (
            f"expected HTTP 404 with found=False for a document that was never successfully "
            f"written, got HTTP {status}: {current!r} -- the refused write landed anyway"
        )
    else:
        assert status == 200 and current.get("_version") == last_landed_version, (
            f"expected the document to remain at _version {last_landed_version} (the last write "
            f"that landed before aoss:WriteDocument was withdrawn), got HTTP {status}: {current!r} "
            "-- the refused write advanced it anyway"
        )

    # --- RESTORE: put the full permission list back. The identical write and the identical mapping
    # read must both succeed again, proving the refusals were the two withdrawn permissions and not
    # a broken endpoint, a stale index or an expired credential.
    _set_index_permissions(ctx, dap_name, coll_name, role_arn, _FULL_INDEX_PERMISSIONS)
    restored_write = _poll_until(
        lambda: _signed(creds, ctx, "PUT", f"{base}/{index}/_doc/blocked", body={"field": "blocked"}),
        lambda r: r[0] in (200, 201),
        budget_s=max(3.0 * grant_latency_s, _REVOKE_FLOOR_S),
        reason="the restored aoss:WriteDocument to take effect",
    )
    assert restored_write[0] in (200, 201), (
        f"expected the identical write to be accepted after restoring aoss:WriteDocument, got HTTP "
        f"{restored_write[0]}: {restored_write[1]!r}"
    )
    status, landed = _poll_until(
        lambda: _signed(creds, ctx, "GET", f"{base}/{index}/_doc/blocked"),
        lambda r: r[0] == 200 and r[1].get("_source", {}).get("field") == "blocked",
        budget_s=_READ_CONSISTENCY_BUDGET_S,
        reason=f"GET /{index}/_doc/blocked to observe the restored write it just made",
        interval_s=2.0,
    )
    assert status == 200 and landed.get("_source", {}).get("field") == "blocked", (
        f"expected the restored document to read back 200 with _source.field == 'blocked', got HTTP "
        f"{status}: {landed!r}"
    )
    status, mapping_again = _poll_until(
        lambda: _signed(creds, ctx, "GET", f"{base}/{index}/_mapping"),
        lambda r: r[0] == 200,
        budget_s=max(3.0 * grant_latency_s, _REVOKE_FLOOR_S),
        reason="the restored aoss:DescribeIndex to take effect",
    )
    assert status == 200 and index in mapping_again, (
        f"expected GET /{index}/_mapping to answer 200 keyed by {index!r} after restoring "
        f"aoss:DescribeIndex, got HTTP {status}: {mapping_again!r}"
    )


# The collection admits only this check's VPC endpoint, which in turn admits only the in-VPC runner.
#: What the suite's 900 s cleanup budget leaves the endpoint's teardowns after the collection delete.
_VPCE_TEARDOWN_S = 900.0 - _DELETE_BUDGET_S


def _private_vpc_endpoint(ctx) -> str:
    """An ACTIVE OpenSearch Serverless VPC endpoint in the run's private subnets whose group admits
    only the in-VPC runner on 443; teardown deletes it and waits until it is gone."""
    ec2 = ctx.client("ec2")
    osc = ctx.client("opensearchserverless")
    net = ctx.network()
    held: list[float] = []

    def until() -> float:
        if not held:
            held.append(time.monotonic() + _VPCE_TEARDOWN_S)
        return held[0]

    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-aoss-vpce-"),
        Description="sim2real opensearchserverless VPC endpoint",
        VpcId=net.vpc_id,
    )["GroupId"]

    def _delete_group() -> None:
        # The endpoint's network interfaces can hold the group briefly after the endpoint is gone.
        deadline = until()
        while True:
            try:
                ec2.delete_security_group(GroupId=sg_id)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "InvalidGroup.NotFound":
                    return
                if code != "DependencyViolation" or time.monotonic() >= deadline:
                    raise
            time.sleep(2)

    ctx.on_cleanup(_delete_group)
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(443)])
    vpce_id = osc.create_vpc_endpoint(
        name=ctx.unique_name("sim2real-vpce-"),
        vpcId=net.vpc_id,
        subnetIds=net.private_subnet_ids,
        securityGroupIds=[sg_id],
    )["createVpcEndpointDetail"]["id"]

    def _delete_endpoint() -> None:
        deadline = until()
        while True:
            try:
                osc.delete_vpc_endpoint(id=vpce_id)
                break
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code != "ConflictException" or time.monotonic() >= deadline:
                    raise
            time.sleep(2)
        while True:
            if not osc.batch_get_vpc_endpoint(ids=[vpce_id]).get("vpcEndpointDetails"):
                return
            if time.monotonic() >= deadline:
                raise AssertionError(f"VPC endpoint {vpce_id} still present at the deadline")
            time.sleep(2)

    ctx.on_cleanup(_delete_endpoint)
    left = ctx.time_left()
    deadline = time.monotonic() + (900.0 if left is None else min(900.0, left))
    status = None
    while time.monotonic() < deadline:
        details = osc.batch_get_vpc_endpoint(ids=[vpce_id]).get("vpcEndpointDetails", [])
        status = details[0].get("status") if details else None
        if status == "ACTIVE":
            return vpce_id
        if status == "FAILED":
            break
        time.sleep(2)
    raise AssertionError(f"VPC endpoint {vpce_id} did not become ACTIVE (last status {status!r})")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
