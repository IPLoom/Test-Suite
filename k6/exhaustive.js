import http from 'k6/http';
import { check, group, sleep } from 'k6';
import { Trend } from 'k6/metrics';
import { BASE_URL, authenticate, authParams, checkOk } from './lib/auth.js';

const authSystemMs = new Trend('iploom_auth_system_ms', true);
const devicesMs = new Trend('iploom_devices_ms', true);
const scansTopologyMs = new Trend('iploom_scans_topology_ms', true);
const eventsMs = new Trend('iploom_events_ms', true);
const analyticsMs = new Trend('iploom_analytics_ms', true);
const dnsMs = new Trend('iploom_dns_ms', true);
const integrationsMs = new Trend('iploom_integrations_ms', true);
const writeCrudMs = new Trend('iploom_write_crud_ms', true);

const SWEEP_VUS = Number(__ENV.VUS || 20);
const SPIKE_VUS = Number(__ENV.SPIKE_VUS || 35);
const WRITE_VUS = Number(__ENV.WRITE_VUS || 3);
const INCLUDE_WRITES = (__ENV.INCLUDE_WRITES || 'true').toLowerCase() === 'true';
const RANGES = ['24h', '7d', '30d'];

const scenarios = {
  // 1. Exhaustive sweep across all safe API routers & query combinations
  full_endpoint_sweep: {
    executor: 'ramping-vus',
    exec: 'fullSweep',
    startVUs: 2,
    stages: [
      { duration: __ENV.RAMP_UP || '30s', target: SWEEP_VUS },
      { duration: __ENV.HOLD || '2m', target: SWEEP_VUS },
      { duration: __ENV.RAMP_DOWN || '20s', target: 0 },
    ],
  },
  // 2. Concurrent DuckDB burst spike overlapping the sweep
  duckdb_spike: {
    executor: 'ramping-vus',
    exec: 'duckdbSpike',
    startTime: '40s',
    startVUs: 0,
    stages: [
      { duration: '20s', target: SPIKE_VUS },
      { duration: '40s', target: SPIKE_VUS },
      { duration: '20s', target: 0 },
    ],
  },
};

if (INCLUDE_WRITES) {
  // 3. Self-cleaning CRUD write contention alongside heavy reads
  scenarios.write_contention = {
    executor: 'constant-vus',
    exec: 'writeContention',
    vus: WRITE_VUS,
    duration: __ENV.WRITE_DURATION || '2m',
    startTime: '15s',
  };
}

export const options = {
  scenarios,
  thresholds: {
    http_req_failed: ['rate<0.02'],
    http_req_duration: ['p(95)<2000', 'p(99)<4000'],
    iploom_auth_system_ms: ['p(95)<600'],
    iploom_devices_ms: ['p(95)<1000'],
    iploom_scans_topology_ms: ['p(95)<1000'],
    iploom_events_ms: ['p(95)<1000'],
    iploom_analytics_ms: ['p(95)<2500'],
    iploom_dns_ms: ['p(95)<2500'],
    iploom_integrations_ms: ['p(95)<1000'],
    ...(INCLUDE_WRITES ? { iploom_write_crud_ms: ['p(95)<1500'] } : {}),
  },
};

export function setup() {
  return authenticate();
}

function getAndTrack(path, tag, token, trend) {
  const res = http.get(`${BASE_URL}${path}`, authParams(token, tag));
  checkOk(res, tag);
  trend.add(res.timings.duration);
  return res;
}

export function fullSweep(data) {
  const { token, deviceId, scanId, configKey } = data;
  const range = RANGES[__ITER % RANGES.length];

  group('auth, config, system & logs', () => {
    const pub1 = http.get(`${BASE_URL}/api/v1/auth/setup-status`, { tags: { name: 'GET /auth/setup-status' } });
    checkOk(pub1, 'setup-status');
    authSystemMs.add(pub1.timings.duration);

    const pub2 = http.get(`${BASE_URL}/api/v1/config/discover`, { tags: { name: 'GET /config/discover' } });
    checkOk(pub2, 'config/discover');
    authSystemMs.add(pub2.timings.duration);

    getAndTrack('/api/v1/auth/me', 'GET /auth/me', token, authSystemMs);
    getAndTrack('/api/v1/config/', 'GET /config/', token, authSystemMs);
    if (configKey) {
      getAndTrack(`/api/v1/config/${encodeURIComponent(configKey)}`, 'GET /config/{key}', token, authSystemMs);
    }
    getAndTrack('/api/v1/system/storage', 'GET /system/storage', token, authSystemMs);
    getAndTrack('/api/v1/system/constants', 'GET /system/constants', token, authSystemMs);
    getAndTrack('/api/v1/logs/?page=1&limit=50', 'GET /logs/', token, authSystemMs);
    getAndTrack('/api/v1/logs/?page=1&limit=50&level=ERROR', 'GET /logs/?level=ERROR', token, authSystemMs);
    getAndTrack('/api/v1/task-events/', 'GET /task-events/', token, authSystemMs);
    getAndTrack('/api/v1/mqtt/status', 'GET /mqtt/status', token, authSystemMs);
    getAndTrack('/api/v1/assets', 'GET /assets', token, authSystemMs);
    getAndTrack('/api/v1/classification/', 'GET /classification/', token, authSystemMs);
  });

  group('devices, quotas & schedules', () => {
    getAndTrack('/api/v1/devices/?page=1&limit=20&sort_by=ip&sort_order=asc', 'GET /devices/', token, devicesMs);
    getAndTrack('/api/v1/devices/?page=1&limit=20&status=online', 'GET /devices/?status=online', token, devicesMs);
    getAndTrack('/api/v1/devices/?page=1&limit=20&status=offline', 'GET /devices/?status=offline', token, devicesMs);
    getAndTrack('/api/v1/devices/?page=1&limit=20&new_only=true', 'GET /devices/?new_only=true', token, devicesMs);
    getAndTrack('/api/v1/devices/?page=1&limit=20&sort_by=last_seen&sort_order=desc', 'GET /devices/?sort=last_seen', token, devicesMs);
    getAndTrack('/api/v1/devices/?page=1&limit=20&search=192', 'GET /devices/?search', token, devicesMs);
    getAndTrack('/api/v1/devices/export/json', 'GET /devices/export/json', token, devicesMs);

    if (deviceId) {
      getAndTrack(`/api/v1/devices/${deviceId}`, 'GET /devices/{id}', token, devicesMs);
      getAndTrack(`/api/v1/devices/${deviceId}/access-status`, 'GET /devices/{id}/access-status', token, devicesMs);
      getAndTrack(`/api/v1/internet-quotas/devices/${deviceId}`, 'GET /internet-quotas/devices/{id}', token, devicesMs);
      getAndTrack(`/api/v1/internet-quotas/devices/${deviceId}/status`, 'GET /internet-quotas/devices/{id}/status', token, devicesMs);
      getAndTrack(`/api/v1/internet-schedules/devices/${deviceId}/schedules`, 'GET /internet-schedules/devices/{id}', token, devicesMs);
    }
  });

  group('scans & topology', () => {
    getAndTrack('/api/v1/scans/?page=1&limit=20', 'GET /scans/', token, scansTopologyMs);
    getAndTrack('/api/v1/scans/gist', 'GET /scans/gist', token, scansTopologyMs);
    if (scanId) {
      getAndTrack(`/api/v1/scans/${scanId}`, 'GET /scans/{id}', token, scansTopologyMs);
      getAndTrack(`/api/v1/scans/${scanId}/results`, 'GET /scans/{id}/results', token, scansTopologyMs);
    }
    getAndTrack('/api/v1/topology/', 'GET /topology/', token, scansTopologyMs);
  });

  group('events & notifications', () => {
    getAndTrack('/api/v1/events/?limit=50', 'GET /events/', token, eventsMs);
    getAndTrack('/api/v1/events/stats', 'GET /events/stats', token, eventsMs);
    getAndTrack('/api/v1/events/count', 'GET /events/count', token, eventsMs);
    if (deviceId) {
      getAndTrack(`/api/v1/events/device/${deviceId}`, 'GET /events/device/{id}', token, eventsMs);
      getAndTrack(`/api/v1/events/device/${deviceId}/count`, 'GET /events/device/{id}/count', token, eventsMs);
      getAndTrack(`/api/v1/events/device/${deviceId}/fidelity`, 'GET /events/device/{id}/fidelity', token, eventsMs);
    }
    getAndTrack('/api/v1/notifications/', 'GET /notifications/', token, eventsMs);
    getAndTrack('/api/v1/notifications/unread-count', 'GET /notifications/unread-count', token, eventsMs);
  });

  group('traffic & security analytics', () => {
    getAndTrack('/api/v1/analytics/summary', 'GET /analytics/summary', token, analyticsMs);
    getAndTrack(`/api/v1/analytics/traffic?range=${range}`, 'GET /analytics/traffic', token, analyticsMs);
    getAndTrack(`/api/v1/analytics/top-devices?range=${range}&limit=10`, 'GET /analytics/top-devices', token, analyticsMs);
    getAndTrack(`/api/v1/analytics/usage-details?range=${range}`, 'GET /analytics/usage-details', token, analyticsMs);
    getAndTrack(`/api/v1/analytics/distribution?range=${range}`, 'GET /analytics/distribution', token, analyticsMs);
    getAndTrack(`/api/v1/analytics/category-usage?range=${range}`, 'GET /analytics/category-usage', token, analyticsMs);
    getAndTrack(`/api/v1/analytics/heatmap?range=${range}`, 'GET /analytics/heatmap', token, analyticsMs);
    getAndTrack('/api/v1/analytics/security/untrusted', 'GET /analytics/security/untrusted', token, analyticsMs);
    getAndTrack('/api/v1/analytics/security/blocked', 'GET /analytics/security/blocked', token, analyticsMs);
    getAndTrack('/api/v1/analytics/security/new-devices', 'GET /analytics/security/new-devices', token, analyticsMs);
    getAndTrack('/api/v1/analytics/security/risky-ports', 'GET /analytics/security/risky-ports', token, analyticsMs);
  });

  group('dns analytics', () => {
    getAndTrack(`/api/v1/analytics/dns/stats?range=${range}`, 'GET /analytics/dns/stats', token, dnsMs);
    getAndTrack(`/api/v1/analytics/dns/traffic?range=${range}`, 'GET /analytics/dns/traffic', token, dnsMs);
    getAndTrack(`/api/v1/analytics/dns/top-domains?range=${range}&limit=10`, 'GET /analytics/dns/top-domains', token, dnsMs);
    getAndTrack(`/api/v1/analytics/dns/top-clients?range=${range}&limit=10`, 'GET /analytics/dns/top-clients', token, dnsMs);
    getAndTrack(`/api/v1/analytics/dns/query-types?range=${range}`, 'GET /analytics/dns/query-types', token, dnsMs);
    getAndTrack(`/api/v1/analytics/dns/risky-devices?range=${range}`, 'GET /analytics/dns/risky-devices', token, dnsMs);
    getAndTrack('/api/v1/analytics/dns/logs?limit=50', 'GET /analytics/dns/logs', token, dnsMs);
    if (deviceId) {
      getAndTrack(`/api/v1/analytics/dns/stats/${deviceId}?range=${range}`, 'GET /analytics/dns/stats/{id}', token, dnsMs);
      getAndTrack(`/api/v1/analytics/dns/logs/${deviceId}/count`, 'GET /analytics/dns/logs/{id}/count', token, dnsMs);
      getAndTrack(`/api/v1/analytics/dns/logs/${deviceId}?limit=20`, 'GET /analytics/dns/logs/{id}', token, dnsMs);
    }
  });

  group('integrations (read-only)', () => {
    getAndTrack('/api/v1/integrations/adguard/config', 'GET /integrations/adguard/config', token, integrationsMs);
    getAndTrack('/api/v1/integrations/adguard/data', 'GET /integrations/adguard/data', token, integrationsMs);
    getAndTrack('/api/v1/integrations/deco/config', 'GET /integrations/deco/config', token, integrationsMs);
    getAndTrack('/api/v1/integrations/deco/data', 'GET /integrations/deco/data', token, integrationsMs);
    if (deviceId) {
      getAndTrack(`/api/v1/integrations/deco/signal-history/${deviceId}`, 'GET /integrations/deco/signal-history/{id}', token, integrationsMs);
    }
    getAndTrack('/api/v1/integrations/openwrt/config', 'GET /integrations/openwrt/config', token, integrationsMs);
    getAndTrack('/api/v1/integrations/openwrt/data', 'GET /integrations/openwrt/data', token, integrationsMs);
    getAndTrack('/api/v1/integrations/tailscale/config', 'GET /integrations/tailscale/config', token, integrationsMs);
    getAndTrack('/api/v1/integrations/tailscale/devices', 'GET /integrations/tailscale/devices', token, integrationsMs);
  });

  group('negative-path & auth guard', () => {
    const unauth = http.get(`${BASE_URL}/api/v1/devices/`, {
      tags: { name: 'GET /devices/ (unauth)' },
      responseCallback: http.expectedStatuses(401),
    });
    check(unauth, { 'unauthenticated rejected with 401': (r) => r.status === 401 });

    const notFound = http.get(`${BASE_URL}/api/v1/devices/00000000-0000-0000-0000-000000000000`, {
      ...authParams(token, 'GET /devices/{missing}'),
      responseCallback: http.expectedStatuses(404),
    });
    check(notFound, { 'missing device returns 404': (r) => r.status === 404 });
  });

  sleep(0.2);
}

export function duckdbSpike(data) {
  const { token } = data;
  const responses = http.batch([
    ['GET', `${BASE_URL}/api/v1/devices/?page=1&limit=50`, null, authParams(token, 'SPIKE /devices/')],
    ['GET', `${BASE_URL}/api/v1/analytics/summary`, null, authParams(token, 'SPIKE /analytics/summary')],
    ['GET', `${BASE_URL}/api/v1/analytics/traffic?range=30d`, null, authParams(token, 'SPIKE /analytics/traffic')],
    ['GET', `${BASE_URL}/api/v1/analytics/heatmap?range=7d`, null, authParams(token, 'SPIKE /analytics/heatmap')],
    ['GET', `${BASE_URL}/api/v1/analytics/dns/stats?range=7d`, null, authParams(token, 'SPIKE /analytics/dns/stats')],
    ['GET', `${BASE_URL}/api/v1/topology/`, null, authParams(token, 'SPIKE /topology/')],
    ['GET', `${BASE_URL}/api/v1/events/?limit=100`, null, authParams(token, 'SPIKE /events/')],
  ]);

  const labels = ['devices', 'summary', 'traffic-30d', 'heatmap-7d', 'dns-stats-7d', 'topology', 'events'];
  responses.forEach((res, i) => checkOk(res, `spike ${labels[i]}`));
  sleep(0.1);
}

export function writeContention(data) {
  const { token } = data;
  const jsonHeaders = {
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
  };

  // Self-cleaning classification rule CRUD cycle to test DuckDB write-lock contention under load
  const ruleName = `k6-perf-${__VU}-${__ITER}`;
  const createRes = http.post(
    `${BASE_URL}/api/v1/classification/`,
    JSON.stringify({
      name: ruleName,
      pattern_hostname: 'k6-test-host-*',
      pattern_vendor: null,
      ports: [8080],
      device_type: 'other',
      icon: 'pi-desktop',
      priority: 999,
    }),
    { ...jsonHeaders, tags: { name: 'POST /classification/' } }
  );
  checkOk(createRes, 'create classification rule');
  writeCrudMs.add(createRes.timings.duration);

  const ruleId = createRes.status === 200 ? createRes.json('id') : null;
  if (ruleId) {
    const updateRes = http.put(
      `${BASE_URL}/api/v1/classification/${ruleId}`,
      JSON.stringify({ priority: 998, name: `${ruleName}-upd` }),
      { ...jsonHeaders, tags: { name: 'PUT /classification/{id}' } }
    );
    checkOk(updateRes, 'update classification rule');
    writeCrudMs.add(updateRes.timings.duration);

    const delRes = http.del(
      `${BASE_URL}/api/v1/classification/${ruleId}`,
      null,
      authParams(token, 'DELETE /classification/{id}')
    );
    checkOk(delRes, 'delete classification rule');
    writeCrudMs.add(delRes.timings.duration);
  }

  sleep(0.5);
}
