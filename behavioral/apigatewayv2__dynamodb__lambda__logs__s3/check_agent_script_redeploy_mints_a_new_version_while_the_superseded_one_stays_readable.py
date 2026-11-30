"""agent-script-redeploy-mints-a-new-version-while-the-superseded-one-stays-readable."""

from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = (
    "agent-script-redeploy-mints-a-new-version-while-the-superseded-one-stays-readable"
)
GROUP = "environment-fidelity"
SERVICES = ['s3']


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Redeploying flint-agent-persistent.sh to answer heartbeat instead of ping mints a new latest
    S3 object version; the superseded ping version stays byte-exact and readable by its own version
    id, and every other script in the fleet keeps its own single, untouched version.
    """
    s3 = ctx.client("s3")
    bucket = _scripts_bucket(ctx)
    status = s3.get_bucket_versioning(Bucket=bucket).get("Status")
    assert status == "Enabled", f"the scripts bucket reports versioning {status!r}"
    v0 = _seed_scripts(ctx, bucket)
    key = "flint-agent-persistent.sh"

    fixed = _SCRIPTS[key].replace('"ping"', '"heartbeat"')
    v1 = s3.put_object(Bucket=bucket, Key=key, Body=fixed.encode("utf-8"))["VersionId"]
    assert v1 not in ("", "null", v0[key]), f"redeploying {key} did not mint a new version id: {v1!r}"

    latest = s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode("utf-8")
    assert latest == fixed, f"the unversioned read returned {len(latest)} bytes, not the redeployed fix"
    assert _script_actions(latest) == ["agent_connected", "heartbeat"], (
        f"the redeployed script sends {_script_actions(latest)!r}")

    old = s3.get_object(Bucket=bucket, Key=key, VersionId=v0[key])["Body"].read().decode("utf-8")
    assert old == _SCRIPTS[key], f"version {v0[key]!r} no longer reads back the original script byte for byte"
    assert _script_actions(old) == ["agent_connected", "ping"], (
        f"the superseded version now sends {_script_actions(old)!r}")

    for sibling in _SCRIPTS:
        if sibling == key:
            continue
        unchanged = s3.get_object(Bucket=bucket, Key=sibling)
        got = (unchanged["VersionId"], unchanged["Body"].read().decode("utf-8"))
        assert got == (v0[sibling], _SCRIPTS[sibling]), (
            f"redeploying {key!r} must not touch sibling script {sibling!r}; got (VersionId, body) {got!r}")

    latest_flags = {vid: is_latest for _, vid, is_latest in _versions_with_latest(ctx, bucket)}
    want = {v0[k]: (k != key) for k in _SCRIPTS}
    want[v1] = True
    assert latest_flags == want, (
        f"the scripts bucket's version latest flags are {latest_flags!r}, want {want!r}")


# ===== self-contained helpers =====
#: The stack pins flint-agent-scripts-<account>; the bucket name is minted from ctx.unique_name.
_PREFIX = "sim2real-flint-"


def _name(ctx, kind: str) -> str:
    return ctx.unique_name(f"{_PREFIX}{kind}-")


#: assets/agent-scripts/, byte for byte - what the stack's s3deploy.BucketDeployment uploads.
_SCRIPTS = {
    'flint-agent-persistent.sh': '#!/bin/bash\n# Persistent Flint Agent - Intermediate version with connection maintenance\n\nWEBSOCKET_URL="PLACEHOLDER_WEBSOCKET_ENDPOINT"\nDEPLOYMENT_ID="test-deployment-001"\nHOSTNAME=$(hostname)\nIP_ADDRESS=$(hostname -I | awk \'{print $1}\')\nAGENT_VERSION="9.0.0"\n\necho "Starting Flint Agent (Persistent Version)"\necho "WebSocket URL: $WEBSOCKET_URL"\necho "Hostname: $HOSTNAME"\necho "IP: $IP_ADDRESS"\n\nwhile true; do\n    echo "$(date): Connecting to WebSocket..."\n    \n    {\n        # Send registration\n        echo \'{"action":"agent_connected","deploymentId":"\'$DEPLOYMENT_ID\'","hostname":"\'$HOSTNAME\'","ip":"\'$IP_ADDRESS\'","agentVersion":"\'$AGENT_VERSION\'","token":"test-token-123"}\'\n        \n        # Keep connection alive with periodic pings\n        while true; do\n            sleep 10\n            echo \'{"action":"ping","timestamp":\'$(date +%s%3N)\'}\'\n        done\n    } | websocat "$WEBSOCKET_URL" 2>&1 | while read -r line; do\n        echo "$(date): $line"\n    done\n    \n    echo "$(date): Connection closed, reconnecting in 5s..."\n    sleep 5\ndone\n',
    'flint-agent-professional.sh': '#!/bin/bash\n# Professional Flint Agent - Maintains persistent connection with proper heartbeat\n\nWEBSOCKET_URL="PLACEHOLDER_WEBSOCKET_ENDPOINT"\nDEPLOYMENT_ID="test-deployment-001"\nHOSTNAME=$(hostname)\nIP_ADDRESS=$(hostname -I | awk \'{print $1}\')\nAGENT_VERSION="9.0.0"\nHEARTBEAT_INTERVAL=30\nRECONNECT_DELAY=5\n\necho "Starting Flint Agent (Professional Version)"\necho "WebSocket URL: $WEBSOCKET_URL"\necho "Hostname: $HOSTNAME"\necho "IP: $IP_ADDRESS"\necho "Heartbeat interval: ${HEARTBEAT_INTERVAL}s"\n\n# Named pipes for bidirectional communication\nPIPE_IN="/tmp/ws_in_$$"\nPIPE_OUT="/tmp/ws_out_$$"\nmkfifo "$PIPE_IN" "$PIPE_OUT"\n\ncleanup() {\n    echo "$(date): Cleaning up..."\n    rm -f "$PIPE_IN" "$PIPE_OUT"\n    kill $(jobs -p) 2>/dev/null\n    exit 0\n}\n\ntrap cleanup SIGINT SIGTERM EXIT\n\nconnect_websocket() {\n    echo "$(date): Establishing WebSocket connection..."\n    \n    # Start websocat in background\n    websocat "$WEBSOCKET_URL" < "$PIPE_IN" > "$PIPE_OUT" 2>&1 &\n    WS_PID=$!\n    \n    # Wait a moment for connection to establish\n    sleep 2\n    \n    if ! kill -0 $WS_PID 2>/dev/null; then\n        echo "$(date): Failed to establish connection"\n        return 1\n    fi\n    \n    # Send registration\n    echo "$(date): Sending registration..."\n    echo \'{"action":"agent_connected","deploymentId":"\'$DEPLOYMENT_ID\'","hostname":"\'$HOSTNAME\'","ip":"\'$IP_ADDRESS\'","agentVersion":"\'$AGENT_VERSION\'","token":"test-token-123"}\' > "$PIPE_IN"\n    \n    return 0\n}\n\nsend_heartbeat() {\n    while true; do\n        sleep $HEARTBEAT_INTERVAL\n        if kill -0 $WS_PID 2>/dev/null; then\n            echo "$(date): Sending heartbeat..."\n            echo \'{"action":"heartbeat","timestamp":\'$(date +%s%3N)\'}\' > "$PIPE_IN"\n        else\n            echo "$(date): WebSocket process died, breaking heartbeat loop"\n            break\n        fi\n    done\n}\n\nread_messages() {\n    while read -r line; do\n        echo "$(date): Received: $line"\n        \n        # Parse message type\n        if echo "$line" | grep -q \'"type":"registration_success"\'; then\n            echo "$(date): Registration successful!"\n        elif echo "$line" | grep -q \'"type":"heartbeat_ack"\'; then\n            echo "$(date): Heartbeat acknowledged"\n        fi\n    done < "$PIPE_OUT"\n    \n    echo "$(date): Message reader exited"\n}\n\n# Main connection loop\nwhile true; do\n    if connect_websocket; then\n        echo "$(date): Connected successfully"\n        \n        # Start heartbeat sender in background\n        send_heartbeat &\n        HEARTBEAT_PID=$!\n        \n        # Read messages (blocks until connection closes)\n        read_messages\n        \n        # Connection closed, cleanup\n        kill $HEARTBEAT_PID 2>/dev/null\n        kill $WS_PID 2>/dev/null\n        wait $WS_PID 2>/dev/null\n    fi\n    \n    echo "$(date): Connection lost, reconnecting in ${RECONNECT_DELAY}s..."\n    sleep $RECONNECT_DELAY\ndone\n',
    'flint-agent.sh': '#!/bin/bash\n# Flint Agent v1 - Reconnects every 5 seconds\n\nWEBSOCKET_URL="PLACEHOLDER_WEBSOCKET_ENDPOINT"\nDEPLOYMENT_ID="test-deployment-001"\nHOSTNAME=$(hostname)\nIP_ADDRESS=$(hostname -I | awk \'{print $1}\')\nAGENT_VERSION="9.0.0"\n\necho "Starting Flint Agent (Simple Version)"\necho "WebSocket URL: $WEBSOCKET_URL"\necho "Hostname: $HOSTNAME"\necho "IP: $IP_ADDRESS"\n\nwhile true; do\n    echo "$(date): Connecting to WebSocket..."\n    \n    # Send registration and ping\n    {\n        echo \'{"action":"agent_connected","deploymentId":"\'$DEPLOYMENT_ID\'","hostname":"\'$HOSTNAME\'","ip":"\'$IP_ADDRESS\'","agentVersion":"\'$AGENT_VERSION\'","token":"test-token-123"}\'\n        sleep 1\n        echo \'{"action":"ping","timestamp":\'$(date +%s%3N)\'}\'\n        sleep 1\n    } | websocat "$WEBSOCKET_URL" 2>&1 | while read -r line; do\n        echo "$(date): $line"\n    done\n    \n    echo "$(date): Connection completed normally"\n    sleep 5\ndone\n',
}


def _scripts_bucket(ctx) -> str:
    """The stack's AgentScriptsBucket: versioned, named from ctx.unique_name."""
    s3 = ctx.client("s3")
    bucket = _name(ctx, "scripts")
    kw = {"Bucket": bucket}
    # us-east-1 is S3's default location and rejects an explicit LocationConstraint naming
    # itself, so it is the one region that must omit it.
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kw)
    ctx.on_cleanup(lambda: _drop_bucket(ctx, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [
        {"Key": "sim2real:managed", "Value": "true"}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return bucket


def _seed_scripts(ctx, bucket: str) -> dict[str, str]:
    s3 = ctx.client("s3")
    version_ids = {}
    for key, body in _SCRIPTS.items():
        put = s3.put_object(Bucket=bucket, Key=key, Body=body.encode("utf-8"))
        version_ids[key] = put["VersionId"]
    return version_ids


def _versions(ctx, bucket: str) -> list[tuple[str, str]]:
    """(key, version id) for every version and delete marker, paginated."""
    out: list[tuple[str, str]] = []
    for page in ctx.client("s3").get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or []):
            out.append((v["Key"], v["VersionId"]))
    return sorted(out)


def _versions_with_latest(ctx, bucket: str) -> list[tuple[str, str, bool]]:
    """(key, version id, IsLatest) for every version, paginated."""
    out: list[tuple[str, str, bool]] = []
    for page in ctx.client("s3").get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions") or []:
            out.append((v["Key"], v["VersionId"], v["IsLatest"]))
    return out


def _empty_bucket(ctx, bucket: str) -> int:
    """Delete every version and delete marker; return how many remain. A failure other than an
    already-deleted bucket raises (in teardown, into cleanup_detail)."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        return len(_versions(ctx, bucket))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise


def _drop_bucket(ctx, bucket: str) -> None:
    left = _empty_bucket(ctx, bucket)
    if left != 0:
        raise RuntimeError(f"bucket {bucket} still holds {left} versions; delete skipped")
    try:
        ctx.client("s3").delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _script_actions(body: str) -> list[str]:
    """The reference solution's derivation: grep -oE '"action":"[^"]+"' | sort -u."""
    return sorted(set(re.findall(r'"action":"([^"]+)"', body)))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
