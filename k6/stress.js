import http from 'k6/http';
import { sleep } from 'k6';
import { BASE_URL, authenticate, authParams, checkOk } from './lib/auth.js';

const MAX_VUS = Number(__ENV.MAX_VUS || 50);

// Progressive stress test targeting DuckDB concurrency (DUCKDB_THREADS=1)
// and Raspberry Pi / ARM latency degradation under burst traffic.
export const options = {
  stages: [
    { duration: '20s', target: Math.ceil(MAX_VUS * 0.2) },
    { duration: '30s', target: Math.ceil(MAX_VUS * 0.5) },
    { duration: '30s', target: MAX_VUS },
    { duration: '20s', target: MAX_VUS },
    { duration: '15s', target: 0 },
  ],
  thresholds: {
    http_req_failed: ['rate<0.05'],
    http_req_duration: ['p(95)<2500'],
  },
};

export function setup() {
  return authenticate();
}

export default function (data) {
  const { token } = data;

  const responses = http.batch([
    ['GET', `${BASE_URL}/api/v1/devices/?page=1&limit=20`, null, authParams(token, 'GET /devices/')],
    ['GET', `${BASE_URL}/api/v1/analytics/summary`, null, authParams(token, 'GET /analytics/summary')],
    ['GET', `${BASE_URL}/api/v1/analytics/traffic?range=24h`, null, authParams(token, 'GET /analytics/traffic')],
    ['GET', `${BASE_URL}/api/v1/topology/`, null, authParams(token, 'GET /topology/')],
    ['GET', `${BASE_URL}/api/v1/events/?limit=50`, null, authParams(token, 'GET /events/')],
  ]);

  const labels = ['devices', 'analytics/summary', 'analytics/traffic', 'topology', 'events'];
  responses.forEach((res, idx) => checkOk(res, labels[idx]));

  sleep(0.25);
}
