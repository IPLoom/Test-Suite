from datetime import datetime, timedelta, timezone

from app.core.app_classifier import classify_app
from app.core.db import commit, get_connection
from app.core.dns_db import get_dns_connection
from app.services.dns_apps import get_dns_app_usage


def test_classify_app_suffix_matching():
    yt = classify_app("rr2---sn-4g5e6nzz.googlevideo.com")
    assert yt and yt["app"] == "YouTube" and yt["category"] == "Streaming"

    nf = classify_app("Netflix.com")
    assert nf and nf["app"] == "Netflix"

    assert classify_app("unknown-local-host.invalid") is None
    assert classify_app("") is None


def test_get_dns_app_usage_and_group_filter(client, auth_header):
    # Ensure schema/tables exist and seed devices + group
    conn = get_connection()
    try:
        conn.execute("INSERT INTO device_groups (id, name) VALUES ('g-kids', 'Kids') ON CONFLICT (id) DO NOTHING")
        conn.execute("INSERT INTO devices (id, ip, name, status, group_id) VALUES ('dev-a', '10.0.0.21', 'Tablet', 'online', 'g-kids')")
        conn.execute("INSERT INTO devices (id, ip, name, status) VALUES ('dev-b', '10.0.0.22', 'Workstation', 'online')")
        commit(conn)
    finally:
        conn.close()

    now = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
    t1 = now - timedelta(minutes=20)
    t2 = now - timedelta(minutes=10)
    dconn = get_dns_connection()
    try:
        dconn.execute("INSERT INTO dns_domains (id, domain) VALUES (1, 'www.youtube.com'), (2, 'api.github.com'), (3, 'unclassified.example')")
        dconn.execute(
            """
            INSERT INTO dns_logs (timestamp, client_ip, device_id, domain_id, query_type, status, is_blocked)
            VALUES
              (?, '10.0.0.21', 'dev-a', 1, 'A', 'NOERROR', FALSE),
              (?, '10.0.0.21', 'dev-a', 1, 'A', 'NOERROR', TRUE),
              (?, '10.0.0.22', 'dev-b', 2, 'A', 'NOERROR', FALSE),
              (?, '10.0.0.22', 'dev-b', 3, 'A', 'NOERROR', FALSE)
            """,
            [t1, t2, t1, t1],
        )
        dconn.commit()
    finally:
        dconn.close()

    res = get_dns_app_usage(now - timedelta(hours=1), now + timedelta(minutes=5))
    assert res["total_classified_queries"] == 3
    by_app = {a["app"]: a for a in res["apps"]}
    assert by_app["YouTube"]["queries"] == 2
    assert by_app["YouTube"]["blocked"] == 1
    assert by_app["YouTube"]["active_minutes_est"] == 10
    assert by_app["YouTube"]["top_client_name"] == "Tablet"
    assert by_app["GitHub"]["queries"] == 1
    assert len(res["daily"]) == 2

    grouped = get_dns_app_usage(now - timedelta(hours=1), now + timedelta(minutes=5), group_id="g-kids")
    assert grouped["total_classified_queries"] == 2
    assert [a["app"] for a in grouped["apps"]] == ["YouTube"]

    # Endpoint smoke + auth
    assert client.get("/api/v1/analytics/dns/apps").status_code in (401, 403)
    api_res = client.get("/api/v1/analytics/dns/apps?range=24h", headers=auth_header)
    assert api_res.status_code == 200, api_res.text
    assert api_res.json()["total_classified_queries"] == 3
