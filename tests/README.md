# DockSec Test Suite

This directory contains unit and integration tests for DockSec.

## Test Structure

- `test_docker_scanner.py`: Unit tests for the DockerSecurityScanner class
- `test_utils.py`: Unit tests for utility functions
- `test_config.py`: Unit tests for configuration management
- `test_integration.py`: Integration tests that test multiple components together
- `conftest.py`: Pytest fixtures and configuration

## Running Tests

### Using unittest
```bash
python -m unittest discover tests
```

### Using pytest (if installed)
```bash
pytest tests/
```

### Running specific test file
```bash
python -m unittest tests.test_docker_scanner
```

An autouse fixture in `conftest.py` blocks outbound `socket.getaddrinfo`,
`connect`, and `connect_ex` calls to non-loopback hosts during pytest runs,
fails the test at teardown even if the exception is caught, and stubs
`docksec.epss._fetch_batch` outside `test_epss.py`. Loopback addresses
(`127.0.0.0/8`, `::1`, `localhost`) and `AF_UNIX` remain allowed. Mark a test
that must reach the network with `@pytest.mark.network`. Subprocesses are not
intercepted by this guard.

## Test Coverage

Currently, tests cover:
- Input validation (image names, file paths, severity levels)
- Tool checking and installation instructions
- Dockerfile loading
- Configuration and API key handling
- LLM initialization
- Basic scanner initialization

## Adding New Tests

When adding new functionality, please add corresponding tests:
1. Unit tests for individual functions/methods
2. Integration tests for workflows
3. Update this README if adding new test categories

