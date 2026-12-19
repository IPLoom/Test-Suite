import http from 'k6/http';
import { group, sleep } from 'k6';
import { Trend } from 'k6/metrics';
import { BASE_URL, authenticate, authParams, checkOk } from './lib/auth.js';

const devicesDuration = new Trend('iploom_devices_duration', true);
const analyticsDuration = new Trend('iploom_analytics_duration', true);
const dnsAnalyticsDuration = new Trend('iploom_dns_analytics_duration', true);
const coreDuration = new Trend('iploom_core_duration', true);

const PEAK_VUS = Number(__ENV.VUS || 15);

// Realistic mixed-workload load test modeling concurrent UI browsing.
export const options = {
  stages: [
    { duration: __ENV.RAMP_UP || '20s', target: PEAK_VUS },
    { duration: __ENV.HOLD || '1m', target: PEAK_VUS },
    { duration: __ENV.RAMP_DOWN || '15s', target: 0 },
  ],
  thresholds: {
    http_req_failed: ['rate<0.01'],
    http_req_duration: ['p(95)<800', 'p(99)<1500'],
    iploom_devices_duration: ['p(95)<500'],
    iploom_analytics_duration: ['p(95)<1000'],
    iploom_dns_analytics_duration: ['p(95)<1000'],
    iploom_core_duration: ['p(95)<400'],
  },
};

export function setup() {
  return authenticate();
}

export default function (data) {
  const { token, deviceId } = data;
  const roll = Math.random();

  if (roll < 0.40) {
    // 40%: Dashboard & Devices page polling/browsing
    group('devices workload', () => {
      const r1 = http.get(`${BASE_URL}/api/v1/devices/?page=1&limit=20&sort_by=ip&sort_order=asc`, authParams(token, 'GET /devices/'));
      checkOk(r1, 'devices list');
      devicesDuration.add(r1.timings.duration);

      const r2 = http.get(`${BASE_URL}/api/v1/devices/?page=1&limit=20&status=online`, authParams(token, 'GET /devices/?status=online'));
      checkOk(r2, 'devices online');
      devicesDuration.add(r2.timings.duration);

      if (deviceId) {
        const r3 = http.get(`${BASE_URL}/api/v1/devices/${deviceId}`, authParams(token, 'GET /devices/{id}'));
        checkOk(r3, 'device detail');
        devicesDuration.add(r3.timings.duration);
      }
    });
  } else if (roll < 0.70) {
    // 30%: Traffic & security analytics (DuckDB aggregation queries)
    group('analytics workload', () => {
      const endpoints = [
        ['/api/v1/analytics/summary', 'GET /analytics/summary'],
        ['/api/v1/analytics/traffic?range=24h', 'GET /analytics/traffic'],
        ['/api/v1/analytics/top-devices?range=24h&limit=5', 'GET /analytics/top-devices'],
        ['/api/v1/analytics/distribution?range=24h', 'GET /analytics/distribution'],
        ['/api/v1/analytics/security/untrusted', 'GET /analytics/security/untrusted'],
      ];
      for (const [path, tag] of endpoints) {
        const res = http.get(`${BASE_URL}${path}`, authParams(token, tag));
        checkOk(res, tag);
        analyticsDuration.add(res.timings.duration);
      }
    });
  } else if (roll < 0.85) {
    // 15%: DNS analytics (separate dns_logs.duckdb)
    group('dns analytics workload', () => {
      const endpoints = [
        ['/api/v1/analytics/dns/stats?range=24h', 'GET /analytics/dns/stats'],
        ['/api/v1/analytics/dns/traffic?range=24h', 'GET /analytics/dns/traffic'],
        ['/api/v1/analytics/dns/top-domains?range=24h&limit=10', 'GET /analytics/dns/top-domains'],
        ['/api/v1/analytics/dns/top-clients?range=24h&limit=10', 'GET /analytics/dns/top-clients'],
      ];
      for (const [path, tag] of endpoints) {
        const res = http.get(`${BASE_URL}${path}`, authParams(token, tag));
        checkOk(res, tag);
        dnsAnalyticsDuration.add(res.timings.duration);
      }
    });
  } else {
    // 15%: Topology, scans, events, notifications
    group('core & feeds workload', () => {
      const endpoints = [
        ['/api/v1/topology/', 'GET /topology/'],
        ['/api/v1/scans/?page=1&limit=20', 'GET /scans/'],
        ['/api/v1/events/?limit=50', 'GET /events/'],
        ['/api/v1/notifications/unread-count', 'GET /notifications/unread-count'],
      ];
      for (const [path, tag] of endpoints) {
        const res = http.get(`${BASE_URL}${path}`, authParams(token, tag));
        checkOk(res, tag);
        coreDuration.add(res.timings.duration);
      }
    });
  }

  sleep(0.5 + Math.random());
}
