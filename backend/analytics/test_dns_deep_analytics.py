import asyncio
from datetime import timedelta
from unittest.mock import MagicMock

from app.core.date_utils import now as utc_now
from app.core.db import get_connection, commit
from app.core.dns_db import get_dns_connection, commit_dns
from app.services.dns_analysis import (
    classify_domain_category,
    compute_subdomain_depth,
    extract_etld1,
    is_doh_bypass_domain,
    normalize_client_proto,
    normalize_rcode,
    shannon_entropy,
)
from app.services.integrations.adguard import AdguardClient


def test_dns_analysis_helpers():
    assert extract_etld1("a.b.netflix.com.") == "netflix.com"
    assert extract_etld1("api.bbc.co.uk") == "bbc.co.uk"
    assert compute_subdomain_depth("a.b.netflix.com") == 2
    assert compute_subdomain_depth("netflix.com") == 0
    assert shannon_entropy("aaaaaaaaaa") == 0.0
    assert shannon_entropy("a9f8k3m2p7q1x5z4b6c0") > 3.8
    assert is_doh_bypass_domain("dns.google") is True
    assert is_doh_bypass_domain("example.com") is False
    assert classify_domain_category("dns.google") == "DoH / DNS Bypass"
    assert classify_domain_category("cdn.netflix.com") == "Streaming"
    assert normalize_rcode("NXDOMAIN") == "NXDOMAIN"
    assert normalize_rcode("OK") == "NOERROR"
    assert normalize_client_proto("") == "plain"
    assert normalize_client_proto("doh") == "doh"


def test_adguard_querylog_pagination_stops_at_since_ts():
    now = utc_now()
    t1 = (now - timedelta(minutes=1)).isoformat()
    t2 = (now - timedelta(minutes=2)).isoformat()
    t3 = (now - timedelta(minutes=10)).isoformat()

    page1 = {"data": [{"time": t1}, {"time": t2}], "oldest": t2}
    page2 = {"data": [{"time": t3}], "oldest": t3}

    ag = AdguardClient("http://192.168.1.2:3000", "admin", "secret")
    mock_session = MagicMock()

    def _fake_get(url, params=None, timeout=10):
        resp = MagicMock()
        resp.ok = True
        resp.raise_for_status = MagicMock()
        if url.endswith("/control/stats"):
            resp.json.return_value = {}
        elif params and params.get("older_than") == t2:
            resp.json.return_value = page2
        else:
            resp.json.return_value = page1
        return resp

    mock_session.get.side_effect = _fake_get
    ag.session = mock_session

    since_ts = (now - timedelta(minutes=5)).timestamp()
    result = ag.get_query_log(since_ts=since_ts, page_size=2, max_pages=5)
    assert len(result["logs"]) == 3
    # 1 stats call + 2 querylog pages (stopped because t3 <= since_ts)
    assert mock_session.get.call_count == 3


def test_deep_dns_endpoints_health_nod_roots_and_anomalies(client, auth_header):
    now = utc_now()
    conn_main = get_connection()
    try:
        conn_main.execute(
            """
            INSERT INTO devices (id, ip, mac, name, display_name, status, is_trusted)
            VALUES
                ('dev-1', '192.168.1.50', 'aa:bb:cc:dd:ee:01', 'workstation', 'Workstation', 'online', TRUE),
                ('dev-2', '192.168.1.51', 'aa:bb:cc:dd:ee:02', 'iot-cam', 'IoT Cam', 'online', FALSE)
            """
        )
        commit(conn_main)
    finally:
        conn_main.close()

    conn_dns = get_dns_connection()
    try:
        # Insert domains
        def _ins_dom(domain, etld1, cat, is_blocked, first_seen):
            conn_dns.execute(
                """
                INSERT INTO dns_domains (domain, category, is_blocked, first_seen, last_seen, etld1, subdomain_depth, domain_len)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id
                """,
                [domain, cat, is_blocked, first_seen, now, etld1, compute_subdomain_depth(domain, etld1), len(domain)],
            )
            return conn_dns.fetchone()[0]

        d_netflix = _ins_dom("api.netflix.com", "netflix.com", "Streaming", False, now - timedelta(hours=2))
        d_doh = _ins_dom("dns.google", "dns.google", "DoH / DNS Bypass", False, now - timedelta(hours=1))
        d_tunnel = _ins_dom(
            "a9f8k3m2p7q1x5z4b6c0w8e2r4t6y9u1i3o5.exfil-test.example",
            "exfil-test.example",
            "General",
            False,
            now - timedelta(minutes=30),
        )
        d_beacon = _ins_dom("ping.beacon-iot.example", "beacon-iot.example", "General", False, now - timedelta(days=3))

        # Regular & cached queries for dev-1
        for i in range(10):
            conn_dns.execute(
                """
                INSERT INTO dns_logs (timestamp, device_id, domain_id, status, query_type, client_ip, response_time, is_blocked, rcode, cached, upstream, client_proto)
                VALUES (?, 'dev-1', ?, 'NOERROR', 'A', '192.168.1.50', ?, FALSE, 'NOERROR', ?, 'https://1.1.1.1/dns-query', 'doh')
                """,
                [now - timedelta(minutes=i + 1), d_netflix, 5 + i * 2, i % 2 == 0],
            )

        # NXDOMAIN spike on dev-2 (25 NXDOMAIN queries)
        for i in range(25):
            nx_dom = _ins_dom(f"dga{i}xyz.bad-dga.example", "bad-dga.example", "General", False, now - timedelta(minutes=20))
            conn_dns.execute(
                """
                INSERT INTO dns_logs (timestamp, device_id, domain_id, status, query_type, client_ip, response_time, is_blocked, rcode, cached, upstream, client_proto)
                VALUES (?, 'dev-2', ?, 'NXDOMAIN', 'A', '192.168.1.51', 12, FALSE, 'NXDOMAIN', FALSE, '8.8.8.8:53', 'plain')
                """,
                [now - timedelta(minutes=15, seconds=i), nx_dom],
            )

        # Tunneling query
        conn_dns.execute(
            """
            INSERT INTO dns_logs (timestamp, device_id, domain_id, status, query_type, client_ip, response_time, is_blocked, rcode, cached, upstream, client_proto)
            VALUES (?, 'dev-2', ?, 'NOERROR', 'TXT', '192.168.1.51', 30, FALSE, 'NOERROR', FALSE, '8.8.8.8:53', 'plain')
            """,
            [now - timedelta(minutes=10), d_tunnel],
        )

        # DoH bypass attempt
        conn_dns.execute(
            """
            INSERT INTO dns_logs (timestamp, device_id, domain_id, status, query_type, client_ip, response_time, is_blocked, rcode, cached, upstream, client_proto)
            VALUES (?, 'dev-1', ?, 'NOERROR', 'A', '192.168.1.50', 10, FALSE, 'NOERROR', FALSE, '8.8.8.8:53', 'plain')
            """,
            [now - timedelta(minutes=5), d_doh],
        )

        # Beaconing: 22 queries spaced exactly 30s apart
        for i in range(22):
            conn_dns.execute(
                """
                INSERT INTO dns_logs (timestamp, device_id, domain_id, status, query_type, client_ip, response_time, is_blocked, rcode, cached, upstream, client_proto)
                VALUES (?, 'dev-2', ?, 'NOERROR', 'A', '192.168.1.51', 8, FALSE, 'NOERROR', FALSE, '8.8.8.8:53', 'plain')
                """,
                [now - timedelta(seconds=30 * (25 - i)), d_beacon],
            )

        # Hourly rollup rows for baseline + rollup consistency test
        for h in range(2, 10):
            conn_dns.execute(
                """
                INSERT INTO dns_device_hourly (hour, device_id, total_queries, blocked_queries, avg_response_ms, nxdomain_queries, cached_queries)
                VALUES (?, 'dev-1', 20, 2, 10.0, 0, 10)
                """,
                [now - timedelta(days=2, hours=h)],
            )
        commit_dns(conn_dns)
    finally:
        conn_dns.close()

    # 1. Health endpoint
    res = client.get("/api/v1/analytics/dns/health?range=24h", headers=auth_header)
    assert res.status_code == 200
    health = res.json()
    assert health["total_queries"] >= 59
    assert health["cache_hit_rate"] > 0
    assert health["latency_ms"]["p95"] >= health["latency_ms"]["p50"]
    assert any(r["label"] == "NXDOMAIN" for r in health["rcodes"])
    assert any(p["label"] == "DOH" for p in health["protocols"])

    # 2. Newly Observed Domains
    res = client.get("/api/v1/analytics/dns/new-domains?range=24h", headers=auth_header)
    assert res.status_code == 200
    nods = res.json()
    nod_domains = {d["domain"] for d in nods}
    assert "api.netflix.com" in nod_domains
    assert "ping.beacon-iot.example" not in nod_domains  # first_seen was 3 days ago

    # 3. Root Domain Rollup
    res = client.get("/api/v1/analytics/dns/root-domains?range=24h", headers=auth_header)
    assert res.status_code == 200
    roots = {r["root_domain"]: r for r in res.json()}
    assert "bad-dga.example" in roots
    assert roots["bad-dga.example"]["unique_subdomains"] == 25

    # 4. Anomalies
    res = client.get("/api/v1/analytics/dns/anomalies?range=24h", headers=auth_header)
    assert res.status_code == 200
    anom = res.json()
    assert anom["summary"]["total_findings"] >= 4
    assert any(x["device_id"] == "dev-2" for x in anom["nxdomain_spikes"])
    assert any("exfil-test.example" in x["etld1"] for x in anom["tunneling_suspects"])
    assert any(x["etld1"] == "beacon-iot.example" for x in anom["beaconing"])
    assert any(x["domain"] == "dns.google" for x in anom["doh_bypass"])

    # 5. Rollup consistency on 7d range (includes dns_device_hourly) + top-clients returns IP
    res = client.get("/api/v1/analytics/dns/stats/dev-1?range=7d", headers=auth_header)
    assert res.status_code == 200
    assert res.json()["total"] >= 160 + 11

    res = client.get("/api/v1/analytics/dns/top-clients?range=7d", headers=auth_header)
    assert res.status_code == 200
    clients_by_id = {c["device_id"]: c for c in res.json() if c.get("device_id")}
    assert clients_by_id["dev-1"]["ip"] == "192.168.1.50"


def test_wave0_schedule_timezone_helper():
    from app.services.internet_schedules import _get_schedule_now

    conn = get_connection()
    try:
        conn.execute("INSERT OR REPLACE INTO config (key, value) VALUES ('timezone', 'UTC')")
        commit(conn)
        dt = _get_schedule_now(conn)
        assert dt.tzinfo is not None
        assert str(dt.tzinfo) == "UTC"
    finally:
        conn.close()


def test_adguard_allowlist_crud_and_paginated_blocked(client, auth_header):
    import json
    from unittest.mock import patch

    # Seed AdGuard config + blocked DNS logs
    conn = get_connection()
    try:
        conn.execute(
            "INSERT OR REPLACE INTO integrations (name, config) VALUES ('adguard', ?)",
            [json.dumps({"url": "http://192.168.1.2:3000", "username": "admin", "password": "pw", "enabled": True, "verified": True})],
        )
        commit(conn)
    finally:
        conn.close()

    now = utc_now()
    conn_dns = get_dns_connection()
    try:
        for i in range(25):
            dom = f"tracker{i}.ads.example"
            conn_dns.execute(
                "INSERT INTO dns_domains (domain, category, is_blocked, first_seen, last_seen, etld1) VALUES (?, 'NotFilteredNotFound', TRUE, ?, ?, 'ads.example') RETURNING id",
                [dom, now, now],
            )
            did = conn_dns.fetchone()[0]
            conn_dns.execute(
                "INSERT INTO dns_logs (timestamp, domain_id, status, query_type, client_ip, response_time, is_blocked) VALUES (?, ?, 'FilteredBlackList', 'A', '192.168.1.50', 2, TRUE)",
                [now - timedelta(seconds=i), did],
            )
        commit_dns(conn_dns)
    finally:
        conn_dns.close()

    # Paginated + searchable blocked queries
    r1 = client.get("/api/v1/integrations/adguard/blocked?page=1&limit=10", headers=auth_header)
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["total"] == 25 and d1["total_pages"] == 3 and len(d1["items"]) == 10
    assert d1["items"][0]["category"] != "NotFilteredNotFound"

    r_search = client.get("/api/v1/integrations/adguard/blocked?search=tracker12", headers=auth_header)
    assert r_search.status_code == 200
    assert r_search.json()["total"] == 1

    # Exclusive Allowlist CRUD + search + pagination
    store = {"rules": ["||bad.com^", "@@||alpha.example^", "@@||beta.example^$important"]}

    def _get_rules(self):
        return list(store["rules"])

    def _set_rules(self, rules):
        store["rules"] = list(rules)
        return True

    with patch.object(AdguardClient, "get_custom_rules", _get_rules), patch.object(AdguardClient, "set_custom_rules", _set_rules):
        g = client.get("/api/v1/integrations/adguard/allowlist?page=1&limit=1", headers=auth_header)
        assert g.status_code == 200
        assert g.json()["total"] == 2 and g.json()["total_pages"] == 2

        gs = client.get("/api/v1/integrations/adguard/allowlist?search=beta", headers=auth_header)
        assert gs.json()["total"] == 1 and gs.json()["items"][0]["important"] is True

        p = client.post("/api/v1/integrations/adguard/allowlist", json={"domain": "gamma.example", "important": True}, headers=auth_header)
        assert p.status_code == 200
        assert "@@||gamma.example^$important" in store["rules"]

        u = client.put("/api/v1/integrations/adguard/allowlist", json={"old_domain": "gamma.example", "new_domain": "delta.example", "important": False}, headers=auth_header)
        assert u.status_code == 200
        assert "@@||delta.example^" in store["rules"]
        assert "@@||gamma.example^$important" not in store["rules"]

        d = client.delete("/api/v1/integrations/adguard/allowlist?domain=delta.example", headers=auth_header)
        assert d.status_code == 200
        assert "||bad.com^" in store["rules"]
        assert not any("delta.example" in r for r in store["rules"])

    # Domain check-host trace
    with patch.object(
        AdguardClient,
        "check_host",
        return_value={
            "domain": "ads.doubleclick.net",
            "action": "blocked",
            "reason": "FilteredBlackList",
            "reason_label": "Blocked by Filter List / Custom Rule",
            "summary": "Blocked by rule '||doubleclick.net^' in AdGuard DNS filter",
            "category": "Ads & Trackers",
            "matched_rules": [{"rule": "||doubleclick.net^", "filter_id": 1, "filter_name": "AdGuard DNS filter"}],
            "cname": None,
            "ip_addrs": [],
            "service_name": None,
            "steps": ["Evaluated 'ads.doubleclick.net'", "Matched rule '||doubleclick.net^'"],
        },
    ):
        chk = client.post("/api/v1/integrations/adguard/check-host", json={"domain": "ads.doubleclick.net"}, headers=auth_header)
        assert chk.status_code == 200
        body = chk.json()
        assert body["action"] == "blocked"
        assert len(body["steps"]) >= 2
