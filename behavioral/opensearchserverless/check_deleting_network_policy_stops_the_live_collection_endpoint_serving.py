"""deleting-network-policy-stops-the-live-collection-endpoint-serving."""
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

CHECK = "deleting-network-policy-stops-the-live-collection-endpoint-serving"
GROUP = "server-side"
SERVICES = ["opensearchserverless"]

# AWS behaviors this check relies on:
#
#   IAM permission. A data access policy is NOT sufficient on its own
#   (developerguide/serverless-data-access.html, "Data access policies versus IAM policies"): the
#   signing principal must ALSO hold the IAM permission `aoss:APIAccessAll` for the collection,
#   "[or] they will receive 403 errors when attempting to send requests to the collection." The
#   check creates a throwaway IAM role holding exactly that permission, scoped to this run's
#   collection, and signs every data-plane request through an assumed session of it.
#   `aoss:DashboardsAccessAll` gates only browser access to Dashboards and is not granted.
#
#   Every body-bearing signed request needs an explicit `x-amz-content-sha256` header, or aoss
#   refuses it with the same generic front-door 403 as a missing IAM grant or a wrong SigV4 scope.
#   A GET-by-id right after its own write is not immediately consistent on aoss, so every read that
#   must observe a just-made write is a bounded poll, never a single GET.
#
#   Deleting the only network policy matched by an ACTIVE collection is permitted by the control
#   plane, and the endpoint then refuses even a fully authorised request with HTTP 401 and an EMPTY
#   body: with no matching network policy the request is refused before aoss builds the JSON 403
#   (`error.type == "forbidden"`) it returns for a wrong SigV4 scope or a missing grant. The
#   collection stays ACTIVE and the document written before the outage survives.
#
#   The network policy admits only the check's own VPC endpoint, whose security group admits only
#   the in-VPC runner on 443. A dropped connection is a request that was not served. Reads and
#   writes stop being served on separate clocks after the delete, so the stop wait probes both.

# ===== helpers =====

DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"
STATE_MARKER = "TARGET_STATE_UNIMPLEMENTED"

_ACTIVE_BUDGET_S = 300.0
_POLICY_PROPAGATION_BUDGET_S = 240.0
_READ_AFTER_WRITE_BUDGET_S = 60.0
_REQUEST_TIMEOUT_S = 25
_DELETE_BUDGET_S = 180.0
_ASSUME_BUDGET_S = 90.0
#: The endpoint flaps between served and refused for ~20-30s right after the network policy is
#: deleted before settling, so the floor has to cover that flap plus _STOP_STABLE_COUNT
#: confirmations at the poll's own interval, not just one round trip.
_STOP_FLOOR_S = 240.0
_STOP_STABLE_COUNT = 3
_RESTORE_FLOOR_S = 90.0
#: Codes AssumeRole answers with while a freshly created role's trust policy propagates.
_ASSUME_TRANSIENT_CODES = ("AccessDenied", "MalformedPolicyDocument", "InvalidClientTokenId")

_UNREACHABLE = "unreachable"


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


def _error_code(fn) -> tuple[str, str]:
    """The ClientError code and message raised by ``fn``. RAISES on unexpected success.

    Returning ``None`` on success would let an over-permissive target pass acceptance off as a code
    mismatch.
    """
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected this call to be refused, but it succeeded with {result!r}")


def _create_role(ctx) -> tuple[str, str]:
    """Create-or-adopt a throwaway IAM role this run's own principal can assume -> ``(arn, name)``.

    Trust-only at this point: the ``aoss:APIAccessAll`` grant is attached separately by
    ``_grant_data_plane_access`` once the collection id it must be scoped to exists.
    """
    iam = ctx.client("iam")
    account = ctx.client("sts").get_caller_identity()["Account"]
    role_name = _aoss_name(ctx, "sim2real-aoss-dp-", maxlen=64)
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
            "Action": "sts:AssumeRole",
        }],
    })
    ctx.on_cleanup(lambda: _delete_role(ctx, role_name))
    iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=trust,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    return iam.get_role(RoleName=role_name)["Role"]["Arn"], role_name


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


def _grant_data_plane_access(ctx, role_name: str, region: str, account: str, coll_id: str) -> None:
    """Attach the ONE IAM identity permission real AWS requires before any signed request reaches
    an aoss collection's data plane: ``aoss:APIAccessAll``, scoped to this collection.

    Confirmed against AWS's own docs (developerguide/serverless-data-access.html): a data access
    policy is NOT sufficient on its own -- "If a principal doesn't have [this] IAM permission, they
    will receive 403 errors when attempting to send requests to the collection."
    """
    ctx.client("iam").put_role_policy(
        RoleName=role_name,
        PolicyName="aoss-api-access",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": "aoss:APIAccessAll",
                "Resource": f"arn:aws:aoss:{region}:{account}:collection/{coll_id}",
            }],
        }),
    )


def _assume(ctx, role_arn: str) -> ReadOnlyCredentials:
    """AssumeRole with a bounded retry over the trust policy's own propagation, never a sleep."""
    sts = ctx.client("sts")
    deadline = time.monotonic() + _ASSUME_BUDGET_S
    last_code = ""
    while time.monotonic() < deadline:
        try:
            creds = sts.assume_role(
                RoleArn=role_arn, RoleSessionName="sim2real-aoss-npdel",
            )["Credentials"]
            return ReadOnlyCredentials(
                creds["AccessKeyId"], creds["SecretAccessKey"], creds["SessionToken"],
            )
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in _ASSUME_TRANSIENT_CODES:
                raise
            last_code = code
        time.sleep(5.0)
    raise AssertionError(
        f"AssumeRole on {role_arn} did not succeed within {_ASSUME_BUDGET_S:.0f}s "
        f"(last error {last_code!r}); the trust policy never propagated"
    )


def _signed(ctx, frozen, method, url, *, body=None, service="aoss"):
    """SigV4-signed HTTPS request to the collection endpoint -> ``(status, parsed_json)``, where
    ``status`` is an int HTTP status or ``_UNREACHABLE`` when no HTTP response came back.

    ``frozen`` is the assumed-role session's own credentials, never the harness's ambient identity:
    the harness role is not what the data access policy or the IAM grant name. An explicit
    ``x-amz-content-sha256`` header is required on any request that carries a body -- without it,
    real aoss refuses every body-bearing signed request with the same generic front-door 403 a
    missing IAM grant produces (see the module header).

    Only ``urllib.error.URLError`` (connection refusal, DNS failure, socket timeout) and a dropped
    connection become ``_UNREACHABLE``; every other exception propagates.
    """
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    if data is not None:
        headers["x-amz-content-sha256"] = hashlib.sha256(data).hexdigest()
    aws_req = AWSRequest(method=method, url=url, data=data, headers=headers)
    SigV4Auth(frozen, service, ctx.region).add_auth(aws_req)
    target, route = ctx.endpoint_route(url)
    req = urllib.request.Request(target, data=data, method=method, headers={**dict(aws_req.headers), **route})
    try:
        with urllib.request.urlopen(req, timeout=_REQUEST_TIMEOUT_S) as resp:
            text = resp.read().decode()
            return resp.status, (json.loads(text) if text else {})
    except urllib.error.HTTPError as exc:  # a URLError subclass -- must come first
        text = exc.read().decode(errors="replace")
        try:
            return exc.code, json.loads(text)
        except ValueError:
            return exc.code, {"raw": text}
    except (urllib.error.URLError, ConnectionResetError) as exc:
        return _UNREACHABLE, {"transport": str(exc)}


def _served(outcome) -> bool:
    status = outcome[0]
    return isinstance(status, int) and 200 <= status < 300


def _network_policy(coll_name: str, vpce_id: str) -> str:
    return json.dumps([
        {
            "Rules": [{"ResourceType": "collection", "Resource": [f"collection/{coll_name}"]}],
            "AllowFromPublic": False,
            "SourceVPCEs": [vpce_id],
        }
    ])


def _create_policies(ctx, coll_name: str, role_arn: str, vpce_id: str) -> str:
    """Network policy (only ``vpce_id``) + data access policy scoped to ``role_arn``. Returns the network
    policy's name, since ``run`` deletes and later re-creates exactly that one as the subject under
    test. The Principal is the ROLE arn: a data access policy's Principal element only ever accepts
    IAM role/user ARNs, never an STS session ARN.
    """
    osc = ctx.client("opensearchserverless")
    net_name = _aoss_name(ctx, "sim2real-aoss-net-")
    osc.create_security_policy(
        type="network", name=net_name, policy=_network_policy(coll_name, vpce_id),
    )
    ctx.on_cleanup(lambda: _delete_policy(ctx, "security", "network", net_name))

    dap_name = _aoss_name(ctx, "sim2real-aoss-dap-")
    osc.create_access_policy(
        type="data",
        name=dap_name,
        policy=json.dumps([
            {
                "Rules": [
                    {
                        "ResourceType": "collection",
                        "Resource": [f"collection/{coll_name}"],
                        "Permission": [
                            "aoss:CreateCollectionItems",
                            "aoss:DescribeCollectionItems",
                        ],
                    },
                    {
                        "ResourceType": "index",
                        "Resource": [f"index/{coll_name}/*"],
                        "Permission": [
                            "aoss:CreateIndex",
                            "aoss:DescribeIndex",
                            "aoss:ReadDocument",
                            "aoss:WriteDocument",
                        ],
                    },
                ],
                "Principal": [role_arn],
            }
        ]),
    )
    ctx.on_cleanup(lambda: _delete_policy(ctx, "access", "data", dap_name))
    return net_name


def _delete_policy(ctx, kind: str, policy_type: str, name: str) -> None:
    osc = ctx.client("opensearchserverless")
    fn = osc.delete_security_policy if kind == "security" else osc.delete_access_policy
    try:
        fn(type=policy_type, name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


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
            f"CreateCollection reported ConflictException for {coll_name!r} but "
            "BatchGetCollection returns no collection under that name"
        )
        detail = found[0]
    holder["id"] = detail["id"]
    return detail["id"]


def _delete_collection_when_stable(ctx, coll_id, timeout_s: float = _DELETE_BUDGET_S) -> None:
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


def _wait_index_creatable(ctx, frozen, base: str, index: str) -> float:
    """Create the index, retrying while the data access policy AND the IAM ``aoss:APIAccessAll``
    grant propagate, and RETURN the measured latency so the later stop/restore windows are
    calibrated on it rather than on a guessed constant.
    """
    deadline = time.monotonic() + _POLICY_PROPAGATION_BUDGET_S
    started = time.monotonic()
    last: tuple = ()
    while time.monotonic() < deadline:
        status, body = _signed(
            ctx, frozen, "PUT", f"{base}/{index}",
            body={"mappings": {"properties": {"field": {"type": "keyword"}}}},
        )
        if status in (200, 201):
            return time.monotonic() - started
        if status == 400 and "resource_already_exists" in json.dumps(body):
            return time.monotonic() - started
        last = (status, body)
        time.sleep(5.0)
    raise AssertionError(
        f"{DATAPLANE_MARKER}: the collection endpoint never authorised PUT /{index} within "
        f"{_POLICY_PROPAGATION_BUDGET_S}s despite a matching data access policy AND a matching "
        f"aoss:APIAccessAll IAM grant (last {last!r})"
    )


def _poll_write(ctx, frozen, url: str, body: dict, timeout_s: float = _POLICY_PROPAGATION_BUDGET_S):
    """Bounded retry of a document PUT, tolerating OpenSearch's native ``security_exception`` while
    write-level authorization propagates.

    `aoss:CreateIndex` (checked by ``_wait_index_creatable``'s PUT of the
    index itself) and `aoss:WriteDocument` (checked here) do NOT propagate on the same clock -- an
    index create can succeed while the very next document write on that same index is refused with
    ``{"error": {"type": "security_exception", "reason": "Authorization failure for the following
    indices: [...]"}}``. That is a genuine, still-propagating permission, not the refusal this check
    exists to test (which happens only after the network policy is deleted, further below) -- so it
    is retried here, never asserted against.
    """
    deadline = time.monotonic() + timeout_s
    last: tuple = ()
    while time.monotonic() < deadline:
        status, resp = _signed(ctx, frozen, "PUT", url, body=body)
        if status in (200, 201):
            return status, resp
        if status == _UNREACHABLE:
            # The endpoint drops the connection until the network policy reaches the VPC endpoint.
            last = (status, resp)
            time.sleep(3.0)
            continue
        if status == 403:
            err_type = str((resp.get("error") or {}).get("type", "")).lower()
            if err_type == "security_exception":
                last = (status, resp)
                time.sleep(3.0)
                continue
        raise AssertionError(
            f"PUT {url} was refused for a reason other than still-propagating write authorization: "
            f"HTTP {status}: {resp!r}"
        )
    raise AssertionError(
        f"PUT {url} never got past OpenSearch's own 'security_exception' within {timeout_s:.0f}s "
        f"(last {last!r}); the aoss:WriteDocument grant never finished propagating"
    )


def _poll_found(ctx, frozen, url: str, timeout_s: float = _READ_AFTER_WRITE_BUDGET_S) -> dict:
    """Bounded poll of GET *url* until it reports ``found: true``, never a single immediate read:
    a GET-by-id issued immediately after its own write is not immediately consistent on aoss.
    """
    deadline = time.monotonic() + timeout_s
    last: tuple = ()
    while time.monotonic() < deadline:
        status, body = _signed(ctx, frozen, "GET", url)
        if status == 200 and body.get("found") is True:
            return body
        last = (status, body)
        time.sleep(2.0)
    raise AssertionError(
        f"{DATAPLANE_MARKER}: GET {url} never reported found=true within {timeout_s:.0f}s after "
        f"its own write was accepted (last {last!r})"
    )


def _poll_absent(ctx, frozen, url: str, timeout_s: float) -> dict:
    """Bounded poll of GET *url* until it reports a stable 404/found=False, tolerating the empty-body
    401 (or a dropped connection) while a just-restored network policy propagates unevenly: one
    successful GET does not mean every subsequent request is authorised yet, as aoss's front door
    keeps refusing some requests for a window after the policy that lifts it is recreated. A 2xx
    here -- the refused write landing after all -- is a real defect and RAISES immediately.
    """
    deadline = time.monotonic() + timeout_s
    last: tuple = ()
    while time.monotonic() < deadline:
        status, body = _signed(ctx, frozen, "GET", url)
        if status == 404 and body.get("found") is False:
            return body
        if status == 200:
            raise AssertionError(
                f"expected {url} to stay not-found after its write was refused, but GET returned "
                f"200: {body!r} -- the refused write landed"
            )
        if (status, body) != (401, {"raw": ""}) and status != _UNREACHABLE:
            raise AssertionError(f"unexpected status polling {url} for absence: {status!r}: {body!r}")
        last = (status, body)
        time.sleep(2.0)
    raise AssertionError(
        f"GET {url} never reported a stable 404 within {timeout_s:.0f}s (last {last!r})"
    )


def _poll_until(probe, accept, *, budget_s: float, reason: str, interval_s: float = 5.0):
    """Bounded retry with a stated reason. RAISES on timeout rather than returning its last value."""
    deadline = time.monotonic() + budget_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if accept(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{reason} did not happen within {budget_s:.0f}s; last observation {last!r}")


def _poll_until_stable(probe, accept, *, budget_s: float, stable_count: int, reason: str,
                        interval_s: float = 5.0):
    """Like ``_poll_until``, but only accepts once ``accept`` holds for ``stable_count`` CONSECUTIVE
    probes in a row -- a freeze detector run against a transition rather than a value.

    Right after a network policy is deleted, the collection endpoint does NOT switch off
    atomically. Consecutive requests alternate between fully served (200, real document content)
    and refused (401) for roughly 20-30s -- almost certainly per-node policy-cache
    invalidation racing across aoss's front door -- before settling into a stable refusal. A bare
    ``_poll_until`` accepts the FIRST refusal it sees, which can be a transient blip inside that
    window rather than the real terminal state (such a blip can even be a 404
    ``index_not_found_exception``, not the eventual stable 401). Any probe that breaks the streak
    resets the count to zero.
    """
    deadline = time.monotonic() + budget_s
    streak = 0
    last = None
    while time.monotonic() < deadline:
        last = probe()
        streak = streak + 1 if accept(last) else 0
        if streak >= stable_count:
            return last
        time.sleep(interval_s)
    raise AssertionError(
        f"{reason} did not settle into a state stable across {stable_count} consecutive probes "
        f"within {budget_s:.0f}s; last observation {last!r}"
    )


# ===== end helpers =====


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "net:private", "plane:data",
      "resource:account-singleton:aoss-vpc-endpoint")
def run(ctx) -> None:
    """A network security policy is a LIVE authorization input: deleting the only policy granting
    access to an ACTIVE collection is permitted and its endpoint then refuses a signed, authorised
    request, while the collection and its data survive and re-creating it restores access.
    """
    osc = ctx.client("opensearchserverless")
    account = ctx.client("sts").get_caller_identity()["Account"]
    coll_name = _aoss_name(ctx, "sim2real-aoss-npdel-", maxlen=64)

    vpce_id = _private_vpc_endpoint(ctx)
    role_arn, role_name = _create_role(ctx)
    net_name = _create_policies(ctx, coll_name, role_arn, vpce_id)
    coll_id = _create_collection(ctx, coll_name)
    _grant_data_plane_access(ctx, role_name, ctx.region, account, coll_id)
    frozen = _assume(ctx, role_arn)
    active = _wait_collection_active(ctx, coll_id)

    endpoint = active.get("collectionEndpoint")
    assert not (p := ctx.published_url_mismatch(endpoint, labels=("aoss",))), p
    base = endpoint.rstrip("/")
    index = "sim2real-npdel"

    # --- POSITIVE CONTROL, and the serve latency L that calibrates every window below.
    serve_latency_s = _wait_index_creatable(ctx, frozen, base, index)

    status, wrote = _poll_write(
        ctx, frozen, f"{base}/{index}/_doc/1", {"field": "before-outage"},
    )
    assert status in (200, 201), (
        f"expected PUT /{index}/_doc/1 to be accepted with 200 or 201 while both policies and the "
        f"IAM grant are in place, got HTTP {status}: {wrote!r}"
    )
    read_back = _poll_found(ctx, frozen, f"{base}/{index}/_doc/1")
    assert read_back.get("_source", {}).get("field") == "before-outage", (
        f"expected the document to read back with _source.field == 'before-outage', got "
        f"{read_back.get('_source')!r}"
    )

    # --- BREAK EXACTLY ONE THING: delete the network policy. The data access policy, the IAM grant,
    # the collection, the index, the credentials and the document all stay exactly as they are.
    osc.delete_security_policy(type="network", name=net_name)
    code, message = _error_code(lambda: osc.get_security_policy(type="network", name=net_name))
    assert code == "ResourceNotFoundException", (
        f"expected the deleted network policy {net_name!r} to be gone (ResourceNotFoundException from "
        f"GetSecurityPolicy), got {code!r} -- on AWS this delete is NOT "
        "blocked even while an ACTIVE collection depends on it"
    )
    assert message == f"Policy with name {net_name} and type network is not found", (
        f"expected the exact ResourceNotFoundException message AWS returns, got {message!r}"
    )

    # --- THE ABSENCE, bounded by the endpoint's OWN measured serve latency times three so a slower
    # but still-correct target cannot be scored as blocked, and required to hold for
    # _STOP_STABLE_COUNT consecutive probes: the endpoint alternates between served and refused for
    # ~20-30s right after the delete before settling, so accepting the first refusal risks scoring a
    # transient blip in that window as the terminal state. Each probe reads the document and writes a
    # throwaway id, because a refused read does not mean writes are refused yet.
    stop_budget_s = max(3.0 * serve_latency_s, _STOP_FLOOR_S)

    def _stop_probe():
        read = _signed(ctx, frozen, "GET", f"{base}/{index}/_doc/1")
        write = _signed(ctx, frozen, "PUT", f"{base}/{index}/_doc/stop-probe", body={"field": "probe"})
        return read, write

    stopped, _ = _poll_until_stable(
        _stop_probe,
        lambda r: not _served(r[0]) and not _served(r[1]),
        budget_s=stop_budget_s,
        stable_count=_STOP_STABLE_COUNT,
        reason=(
            f"the collection endpoint to stop serving once its only matching network policy was "
            f"deleted (serve latency measured at {serve_latency_s:.1f}s on this wiring, so the window "
            f"is 3x that with a {_STOP_FLOOR_S:.0f}s floor)"
        ),
        interval_s=10.0,
    )
    assert stopped[0] in (401, _UNREACHABLE), (
        f"expected the endpoint's refusal after the network policy was deleted to be HTTP 401 "
        f"(aoss's response when NO network policy matches the collection "
        f"at all -- distinct from the 403 'forbidden' it returns for a wrong SigV4 scope or a missing "
        f"aoss:APIAccessAll IAM grant, both of which still have a MATCHING network policy) or a "
        f"transport failure, got {stopped[0]!r}: {stopped[1]!r} -- neither a 404 nor a 5xx is a "
        "network-access refusal"
    )
    if stopped[0] == 401:
        assert stopped[1] == {"raw": ""}, (
            f"expected the 401 for a request with no matching network policy to carry an empty body "
            f"(a 401 WITH a JSON error body would mean a different refusal path), got {stopped[1]!r}"
        )

    # --- SECOND INDEPENDENT OBSERVABLE: a WRITE is refused too, so the withdrawal is not read-only...
    status, write_refused = _signed(
        ctx, frozen, "PUT", f"{base}/{index}/_doc/2", body={"field": "during-outage"},
    )
    assert not (isinstance(status, int) and 200 <= status < 300), (
        f"expected a write to be refused while no network policy matches the collection, got HTTP "
        f"{status}: {write_refused!r}"
    )
    # ...and the control plane still reports the collection healthy, so the refusal is the policy and
    # not a dead collection.
    still = osc.batch_get_collection(ids=[coll_id])["collectionDetails"][0]
    assert still["status"] == "ACTIVE", (
        f"expected the collection to stay ACTIVE while its endpoint refused, got {still['status']!r} "
        "-- deleting a network policy must not tear the collection down"
    )
    assert still["collectionEndpoint"].rstrip("/") == base, (
        f"expected the published collectionEndpoint to stay {base!r} through the outage, got "
        f"{still.get('collectionEndpoint')!r}"
    )

    # --- RESTORE: re-create the byte-identical network policy under the same name.
    osc.create_security_policy(
        type="network", name=net_name, policy=_network_policy(coll_name, vpce_id),
    )
    _poll_until(
        lambda: _signed(ctx, frozen, "GET", f"{base}/{index}/_doc/1"),
        _served,
        budget_s=max(3.0 * serve_latency_s, _RESTORE_FLOOR_S),
        reason="re-creating the identical network policy to make the endpoint serve again",
        interval_s=10.0,
    )

    # --- THE DATA SURVIVED. A network policy gates ACCESS, not storage: the document written before
    # the outage must read back unchanged, and the document whose write was refused must be absent.
    # Both reads are bounded polls, not a single GET: the network policy's
    # restoration does not authorise every subsequent request the instant one request succeeds (the
    # RESTORE poll above already observed ONE served response) -- a following read can still see a
    # transient 401 while the rest of aoss's front door catches up.
    restore_budget_s = max(3.0 * serve_latency_s, _RESTORE_FLOOR_S)
    survived = _poll_found(ctx, frozen, f"{base}/{index}/_doc/1", timeout_s=restore_budget_s)
    assert survived.get("_source", {}).get("field") == "before-outage", (
        f"expected the pre-outage document to read back with _source.field == 'before-outage' after "
        f"the network policy was restored, got {survived.get('_source')!r} -- a network policy must "
        "gate access, not destroy data"
    )
    _poll_absent(ctx, frozen, f"{base}/{index}/_doc/2", timeout_s=restore_budget_s)


#: The share of the suite's 900 s cleanup budget left to the VPC endpoint and its group, which are
#: deleted after the collection.
_VPCE_TEARDOWN_S = 900.0 - _DELETE_BUDGET_S - 60.0
#: An OpenSearch Serverless VPC endpoint reaches ACTIVE within minutes of its create.
_VPCE_ACTIVE_BUDGET_S = 600.0


def _private_vpc_endpoint(ctx) -> str:
    """An ACTIVE OpenSearch Serverless VPC endpoint in the run's private subnets whose group admits
    only the in-VPC runner on 443; teardown deletes it, waits until it is gone, then deletes the group."""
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
        # The endpoint's network interfaces can hold the group for a while after the endpoint is gone.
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
                raise AssertionError(f"VPC endpoint {vpce_id} still present at the cleanup deadline")
            time.sleep(2)

    ctx.on_cleanup(_delete_endpoint)
    left = ctx.time_left()
    deadline = time.monotonic() + (
        _VPCE_ACTIVE_BUDGET_S if left is None else max(1.0, min(_VPCE_ACTIVE_BUDGET_S, left - 5.0))
    )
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
