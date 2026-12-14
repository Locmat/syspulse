"""Integration tests for SysPulse FastAPI endpoints, auth, and alert deduplication."""

from fastapi.testclient import TestClient

AUTH_HEADERS = {"X-API-Key": "test-secret-key"}


def _sample_payload(
    hostname: str = "rhel9-node-01",
    cpu: float = 22.5,
    memory: float = 41.0,
    disk: float = 35.0,
    ssh_fails: int = 0,
    score: int = 100,
) -> dict:
    return {
        "hostname": hostname,
        "os_name": "Red Hat Enterprise Linux 9.3 (Plow)",
        "ip_address": "10.0.1.15",
        "cpu_percent": cpu,
        "memory_percent": memory,
        "disk_percent": disk,
        "load_1m": 0.42,
        "uptime_seconds": 86400,
        "ssh_failed_logins": ssh_fails,
        "hardening_score": score,
        "checks": [
            {
                "code": "ssh_root_login_disabled",
                "title": "SSH Root Login Disabled",
                "passed": score == 100,
                "detail": "PermitRootLogin = no" if score == 100 else "PermitRootLogin = yes",
                "remediation": (
                    "sudo sed -i 's/^#*PermitRootLogin.*/PermitRootLogin no/' "
                    "/etc/ssh/sshd_config"
                ),
            }
        ],
    }


def test_health_and_dashboard(client: TestClient) -> None:
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok", "database": "connected"}

    home = client.get("/")
    assert home.status_code == 200
    assert "SysPulse" in home.text


def test_ingest_requires_valid_api_key(client: TestClient) -> None:
    res_missing = client.post("/api/v1/ingest", json=_sample_payload())
    assert res_missing.status_code == 401

    res_wrong = client.post(
        "/api/v1/ingest",
        json=_sample_payload(),
        headers={"X-API-Key": "wrong-key"},
    )
    assert res_wrong.status_code == 401


def test_ingest_overview_history_and_alert_deduplication(client: TestClient) -> None:
    # Healthy node ingestion
    ok_res = client.post(
        "/api/v1/ingest",
        json=_sample_payload(hostname="rhel9-prod-01", score=100),
        headers=AUTH_HEADERS,
    )
    assert ok_res.status_code == 200
    assert ok_res.json() == {"status": "accepted", "host_status": "healthy", "alerts_triggered": 0}

    # Misconfigured node under SSH brute force -> triggers 2 critical alerts
    bad_payload = _sample_payload(hostname="rhel9-edge-02", ssh_fails=8, score=50)
    first_bad = client.post("/api/v1/ingest", json=bad_payload, headers=AUTH_HEADERS)
    assert first_bad.status_code == 200
    assert first_bad.json()["host_status"] == "critical"
    assert first_bad.json()["alerts_triggered"] == 2

    # Second identical heartbeat must deduplicate open alerts (alerts_triggered == 0)
    second_bad = client.post("/api/v1/ingest", json=bad_payload, headers=AUTH_HEADERS)
    assert second_bad.status_code == 200
    assert second_bad.json()["alerts_triggered"] == 0

    overview = client.get("/api/v1/overview").json()
    assert overview["total_hosts"] == 2
    assert overview["healthy_hosts"] == 1
    assert overview["critical_hosts"] == 1
    assert overview["open_alerts"] == 2

    hosts = client.get("/api/v1/hosts").json()
    assert [h["hostname"] for h in hosts] == ["rhel9-edge-02", "rhel9-prod-01"]

    history = client.get("/api/v1/hosts/rhel9-edge-02/history?limit=10").json()
    assert len(history["snapshots"]) == 2
    assert len(history["hardening_checks"]) == 1
    assert history["hardening_checks"][0]["passed"] is False

    # Resolving all open alerts moves node status back to healthy
    alerts = client.get("/api/v1/alerts?status=open").json()
    assert len(alerts) == 2
    for alert in alerts:
        resolve_res = client.post(
            f"/api/v1/alerts/{alert['id']}/resolve",
            headers=AUTH_HEADERS,
        )
        assert resolve_res.status_code == 200
        assert resolve_res.json()["is_resolved"] is True

    assert client.get("/api/v1/alerts?status=open").json() == []
    updated_hosts = {h["hostname"]: h for h in client.get("/api/v1/hosts").json()}
    assert updated_hosts["rhel9-edge-02"]["status"] == "healthy"
