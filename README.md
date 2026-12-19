# IPLoom Test Suite

[![CI Test Gate](https://github.com/IPLoom/IPLoom-Home-Network-Management-System/actions/workflows/docker-publish.yml/badge.svg)](https://github.com/IPLoom/IPLoom-Home-Network-Management-System/actions/workflows/docker-publish.yml)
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
