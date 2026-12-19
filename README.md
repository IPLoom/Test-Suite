# IPLoom Test Suite

[![Python 3.12+](https://img.shields.io/badge/python-3.12+-0f172a?logo=python&logoColor=white)](https://www.python.org/)
[![pytest](https://img.shields.io/badge/tested%20with-pytest-0f172a?logo=pytest&logoColor=white)](https://docs.pytest.org/)
[![Documentation Status](https://readthedocs.org/projects/iploom/badge/?version=latest)](https://iploom.readthedocs.io/en/latest/?badge=latest)

Automated backend API, security, and stability tests for [IPLoom-Home-Network-Management-System](https://github.com/IPLoom/IPLoom-Home-Network-Management-System).

## Prerequisites

- Python 3.12+
- Backend dependencies installed from `IPLoom-Home-Network-Management-System/backend/requirements.txt`
- Test dependencies from `requirements.txt`

```bash
pip install -r ../IPLoom-Home-Network-Management-System/backend/requirements.txt
pip install -r requirements.txt
```

## Running Tests

```bash
pytest -q
```

Run a specific file:

```bash
pytest test_p0_security.py -q
```

Each test runs against an isolated temporary DuckDB database configured in `conftest.py`.

## API Performance Tests (k6)

Located in `k6/`. Requires [k6](https://grafana.com/docs/k6/latest/set-up/install-k6/) and a running IPLoom backend.

Configure credentials and target server in `.env` at the `Test-Suite/` root (gitignored; copy from `.env.example`):

```bash
# Uses BASE_URL, USERNAME, PASSWORD from Test-Suite/.env
./k6/run.sh smoke

# Override target server via 2nd argument or env var
./k6/run.sh load http://192.168.1.50:8000
./k6/run.sh exhaustive http://192.168.1.50:8000
BASE_URL=http://192.168.1.50:8000 ./k6/run.sh stress
```

Suites:

- `smoke` — fast sanity check across core, analytics, and security endpoints
- `load` — weighted mixed-workload test (15 VUs) with per-group latency trends
- `stress` — progressive burst up to 50 VUs targeting DuckDB concurrency
- `exhaustive` — full 60+ endpoint sweep across all routers (including multi-range analytics `24h`/`7d`/`30d`, DNS, integrations, negative-path `401`/`404` checks), overlapping DuckDB spike (`SPIKE_VUS`), and self-cleaning CRUD write-contention (`INCLUDE_WRITES=true`)

Environment variables (`Test-Suite/.env` or CLI override):

- `BASE_URL` — Target backend URL (default: `http://localhost:8000`)
- `USERNAME` / `PASSWORD` — Login credentials (authenticates once in `setup()`)
- `AUTH_TOKEN` — Pre-issued Bearer JWT (skips login)
- `AUTO_REGISTER=true` — Auto-register initial admin user if DB has no users
- `ENV_FILE` — Custom env file path (default: `Test-Suite/.env`)
- `VUS`, `SPIKE_VUS`, `WRITE_VUS`, `INCLUDE_WRITES`, `RAMP_UP`, `HOLD`, `RAMP_DOWN`, `MAX_VUS`, `ITERATIONS` — Override test profiles
