import http from 'k6/http';
import { group, sleep } from 'k6';
import { BASE_URL, authenticate, authParams, checkOk } from './lib/auth.js';

// Fast sanity check across core, analytics, and security endpoints before load/stress runs.
export const options = {
  vus: Number(__ENV.VUS || 1),
  iterations: Number(__ENV.ITERATIONS || 3),
  thresholds: {
    http_req_failed: ['rate<0.01'],
    http_req_duration: ['p(95)<1000'],
  },
};

export function setup() {
  return authenticate();
}

export default function (data) {
  const { token, deviceId } = data;

  group('auth & system', () => {
    checkOk(http.get(`${BASE_URL}/api/v1/auth/setup-status`, { tags: { name: 'GET /auth/setup-status' } }), 'setup-status');
    checkOk(http.get(`${BASE_URL}/api/v1/auth/me`, authParams(token, 'GET /auth/me')), 'auth/me');
    checkOk(http.get(`${BASE_URL}/api/v1/config/`, authParams(token, 'GET /config/')), 'config');
    checkOk(http.get(`${BASE_URL}/api/v1/system/storage`, authParams(token, 'GET /system/storage')), 'system/storage');
    checkOk(http.get(`${BASE_URL}/api/v1/system/constants`, authParams(token, 'GET /system/constants')), 'system/constants');
  });

  group('devices, scans & topology', () => {
    checkOk(http.get(`${BASE_URL}/api/v1/devices/?page=1&limit=20`, authParams(token, 'GET /devices/')), 'devices list');
    if (deviceId) {
      checkOk(http.get(`${BASE_URL}/api/v1/devices/${deviceId}`, authParams(token, 'GET /devices/{id}')), 'device detail');
    }
    checkOk(http.get(`${BASE_URL}/api/v1/topology/`, authParams(token, 'GET /topology/')), 'topology');
    checkOk(http.get(`${BASE_URL}/api/v1/scans/?page=1&limit=20`, authParams(token, 'GET /scans/')), 'scans list');
    checkOk(http.get(`${BASE_URL}/api/v1/scans/gist`, authParams(token, 'GET /scans/gist')), 'scans gist');
  });

  group('events & notifications', () => {
    checkOk(http.get(`${BASE_URL}/api/v1/events/?limit=50`, authParams(token, 'GET /events/')), 'events');
    checkOk(http.get(`${BASE_URL}/api/v1/events/stats`, authParams(token, 'GET /events/stats')), 'events stats');
    checkOk(http.get(`${BASE_URL}/api/v1/events/count`, authParams(token, 'GET /events/count')), 'events count');
    checkOk(http.get(`${BASE_URL}/api/v1/notifications/`, authParams(token, 'GET /notifications/')), 'notifications');
    checkOk(http.get(`${BASE_URL}/api/v1/notifications/unread-count`, authParams(token, 'GET /notifications/unread-count')), 'unread count');
    checkOk(http.get(`${BASE_URL}/api/v1/task-events/`, authParams(token, 'GET /task-events/')), 'task events');
  });

  group('analytics & security', () => {
    checkOk(http.get(`${BASE_URL}/api/v1/analytics/summary`, authParams(token, 'GET /analytics/summary')), 'analytics summary');
    checkOk(http.get(`${BASE_URL}/api/v1/analytics/traffic?range=24h`, authParams(token, 'GET /analytics/traffic')), 'analytics traffic');
    checkOk(http.get(`${BASE_URL}/api/v1/analytics/top-devices?range=24h&limit=5`, authParams(token, 'GET /analytics/top-devices')), 'top devices');
    checkOk(http.get(`${BASE_URL}/api/v1/analytics/distribution?range=24h`, authParams(token, 'GET /analytics/distribution')), 'distribution');
    checkOk(http.get(`${BASE_URL}/api/v1/analytics/dns/stats?range=24h`, authParams(token, 'GET /analytics/dns/stats')), 'dns stats');
    checkOk(http.get(`${BASE_URL}/api/v1/analytics/dns/top-domains?range=24h&limit=10`, authParams(token, 'GET /analytics/dns/top-domains')), 'dns top domains');
    checkOk(http.get(`${BASE_URL}/api/v1/analytics/security/untrusted`, authParams(token, 'GET /analytics/security/untrusted')), 'security untrusted');
    checkOk(http.get(`${BASE_URL}/api/v1/analytics/security/risky-ports`, authParams(token, 'GET /analytics/security/risky-ports')), 'security risky ports');
  });

  sleep(1);
}
