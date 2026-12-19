import http from 'k6/http';
import { check, fail } from 'k6';

export const BASE_URL = (__ENV.BASE_URL || 'http://localhost:8000').replace(/\/+$/, '');
const USERNAME = __ENV.USERNAME || 'admin';
const PASSWORD = __ENV.PASSWORD || 'admin';
const AUTO_REGISTER = (__ENV.AUTO_REGISTER || 'false').toLowerCase() === 'true';

/**
 * Authenticate once in setup() so VUs reuse the JWT and don't trip
 * the in-memory login rate limiter (/api/v1/auth/login).
 *
 * Accepts a pre-issued AUTH_TOKEN env var to skip login entirely.
 */
export function authenticate() {
  if (__ENV.AUTH_TOKEN) {
    return buildSetupContext(__ENV.AUTH_TOKEN);
  }

  if (AUTO_REGISTER) {
    const statusRes = http.get(`${BASE_URL}/api/v1/auth/setup-status`);
    if (statusRes.status === 200 && statusRes.json('user_exists') === false) {
      http.post(
        `${BASE_URL}/api/v1/auth/register`,
        JSON.stringify({
          username: USERNAME,
          password: PASSWORD,
          full_name: 'k6 Perf User',
          region: 'US',
        }),
        { headers: { 'Content-Type': 'application/json' } }
      );
    }
  }

  const loginRes = http.post(
    `${BASE_URL}/api/v1/auth/login`,
    { username: USERNAME, password: PASSWORD },
    { tags: { name: 'POST /api/v1/auth/login' }, timeout: '10s' }
  );

  if (loginRes.status === 0 || !loginRes.body) {
    fail(
      `Cannot reach ${BASE_URL}/api/v1/auth/login (${loginRes.error || 'no response'}). ` +
        `Check BASE_URL in Test-Suite/.env or pass the real target URL.`
    );
  }

  const ok = check(loginRes, {
    'login status 200': (r) => r.status === 200,
    'login returns access_token': (r) => r.status === 200 && Boolean(r.json('access_token')),
  });

  if (!ok) {
    fail(
      `Auth failed (HTTP ${loginRes.status}) at ${BASE_URL}/api/v1/auth/login: ${loginRes.body}. ` +
        `Check USERNAME/PASSWORD, AUTH_TOKEN, or AUTO_REGISTER=true.`
    );
  }

  return buildSetupContext(loginRes.json('access_token'));
}

function buildSetupContext(token) {
  let deviceId = null;
  let scanId = null;
  let configKey = null;

  const devRes = http.get(`${BASE_URL}/api/v1/devices/?page=1&limit=1`, authParams(token, 'setup-devices'));
  if (devRes.status === 200) {
    const items = devRes.json('items');
    if (Array.isArray(items) && items.length > 0 && items[0].id) {
      deviceId = items[0].id;
    }
  }

  const scanRes = http.get(`${BASE_URL}/api/v1/scans/?page=1&limit=1`, authParams(token, 'setup-scans'));
  if (scanRes.status === 200) {
    const items = scanRes.json('items');
    if (Array.isArray(items) && items.length > 0 && items[0].id) {
      scanId = items[0].id;
    }
  }

  const cfgRes = http.get(`${BASE_URL}/api/v1/config/`, authParams(token, 'setup-config'));
  if (cfgRes.status === 200) {
    const items = cfgRes.json();
    if (Array.isArray(items) && items.length > 0 && items[0].key) {
      configKey = items[0].key;
    }
  }

  return { token, deviceId, scanId, configKey };
}

export function authParams(token, nameTag) {
  const params = {
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: 'application/json',
    },
  };
  if (nameTag) {
    params.tags = { name: nameTag };
  }
  return params;
}

export function checkOk(res, label) {
  return check(res, {
    [`${label}: status 200`]: (r) => r.status === 200,
    [`${label}: valid JSON`]: (r) => {
      if (!r.body) return false;
      try {
        r.json();
        return true;
      } catch (_) {
        return false;
      }
    },
  });
}
