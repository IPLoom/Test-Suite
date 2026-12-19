# IPLoom Test Suite

Automated backend API, security, and stability tests for [IPLoom-Home-Network-Management-System](../IPLoom-Home-Network-Management-System).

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
