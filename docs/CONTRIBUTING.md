# 🤝 Contributing to ReconX

Thank you for your interest in contributing to ReconX! This document provides guidelines and instructions for contributing.

---

## Table of Contents

1. [Development Setup](#development-setup)
2. [Project Structure](#project-structure)
3. [Adding a New Module](#adding-a-new-module)
4. [Code Style](#code-style)
5. [Testing](#testing)
6. [Pull Request Process](#pull-request-process)
7. [Reporting Issues](#reporting-issues)

---

## Development Setup

1. **Fork & clone the repository:**

```bash
git clone https://github.com/yourusername/reconx.git
cd reconx
```

2. **Create a virtual environment:**

```bash
python -m venv .venv
source .venv/bin/activate  # macOS/Linux
# .venv\Scripts\activate   # Windows
```

3. **Install in development mode:**

```bash
pip install -e '.[dev]'
```

4. **Verify your setup:**

```bash
reconx --version
pytest tests/ -v
```

---

## Project Structure

```
reconx/
├── reconx/
│   ├── __init__.py
│   ├── cli.py              # Click CLI commands
│   ├── core/
│   │   ├── config.py       # Configuration management
│   │   ├── database.py     # SQLite scan storage
│   │   ├── logger.py       # Logging & banner
│   │   ├── models.py       # Pydantic data models
│   │   ├── pipeline.py     # Module orchestration
│   │   └── scope.py        # Scope management
│   ├── modules/
│   │   ├── __init__.py     # MODULE_REGISTRY
│   │   ├── base.py         # ReconModule ABC
│   │   ├── subdomain.py
│   │   ├── portscan.py
│   │   └── ...
│   └── reporters/
│       ├── json_reporter.py
│       ├── html_reporter.py
│       └── markdown_reporter.py
├── tests/
├── configs/
├── docs/
└── pyproject.toml
```

---

## Adding a New Module

### Step 1: Create the Module File

Create `reconx/modules/your_module.py`:

```python
"""
Your Module — Brief description of what it does.
"""

from reconx.modules.base import ReconModule


class YourModule(ReconModule):
    name = "yourmodule"
    description = "Brief description of what this module does"

    async def run(self, target, config, context=None):
        """Execute the module logic.

        Args:
            target: Target object with .domain attribute.
            config: ScanConfig with module-specific settings.
            context: Dict of results from previously run modules.

        Returns:
            List of result objects (use appropriate model from core.models).
        """
        results = []

        # Your reconnaissance logic here
        # Use aiohttp for HTTP requests
        # Use asyncio for concurrency

        return results
```

### Step 2: Register the Module

Add your module to `reconx/modules/__init__.py`:

```python
from reconx.modules.your_module import YourModule

MODULE_REGISTRY = {
    # ... existing modules ...
    "yourmodule": YourModule,
}
```

### Step 3: Add a Data Model (if needed)

If your module returns a new type of result, add a Pydantic model to `reconx/core/models.py`:

```python
class YourResult(BaseModel):
    """Result from YourModule."""
    field_1: str
    field_2: int
    # ... etc
```

### Step 4: Add Configuration

Add default configuration options to `configs/default.yaml`:

```yaml
yourmodule:
  enabled: true
  option_1: "default_value"
```

### Step 5: Write Tests

Create `tests/test_yourmodule.py` with at least:

- One happy-path test
- One error-handling test
- Mock all external I/O

### Step 6: Update Documentation

- Add your module to `docs/MODULES.md`
- Update the module count in `README.md`

---

## Code Style

We use the following tools to enforce consistent style:

| Tool | Purpose | Config |
|------|---------|--------|
| **black** | Code formatting | `line-length = 100` |
| **isort** | Import sorting | `profile = "black"` |
| **flake8** | Linting | `max-line-length = 120` |

### Before Committing

```bash
# Format code
black reconx/ tests/
isort reconx/ tests/

# Check for issues
flake8 reconx/ --max-line-length=120
```

### General Guidelines

- Use type hints for all function signatures
- Write docstrings for all public classes and functions
- Keep functions focused and under 50 lines where possible
- Use `async/await` for all I/O-bound operations
- Prefer `aiohttp` over `requests` for HTTP calls
- Never hardcode credentials or API keys

---

## Testing

### Running Tests

```bash
# All tests
pytest tests/ -v

# With coverage
pytest tests/ -v --cov=reconx --cov-report=term-missing

# Specific test file
pytest tests/test_yourmodule.py -v

# Specific test function
pytest tests/test_yourmodule.py::test_specific_function -v
```

### Testing Requirements

- All tests must pass before submitting a PR
- New modules must include tests with ≥80% coverage
- Mock all external network calls — tests must run offline
- Use `pytest.mark.asyncio` for async tests
- Use `unittest.mock.AsyncMock` for mocking async functions

---

## Pull Request Process

1. **Create a feature branch:**
   ```bash
   git checkout -b feature/your-module-name
   ```

2. **Make your changes** following the guidelines above.

3. **Run the full test suite:**
   ```bash
   pytest tests/ -v --cov=reconx
   black --check reconx/ tests/
   isort --check reconx/ tests/
   flake8 reconx/ --max-line-length=120
   ```

4. **Commit with a descriptive message:**
   ```bash
   git commit -m "feat: add XYZ module for ABC detection"
   ```

5. **Push and open a PR** against the `main` branch.

6. **PR Requirements:**
   - All CI checks must pass
   - At least one maintainer review
   - Documentation updated
   - Tests included

### Commit Message Convention

We follow [Conventional Commits](https://www.conventionalcommits.org/):

- `feat:` — New feature
- `fix:` — Bug fix
- `docs:` — Documentation changes
- `test:` — Adding or updating tests
- `refactor:` — Code change that neither fixes a bug nor adds a feature
- `chore:` — Build process or auxiliary tool changes

---

## Reporting Issues

When opening an issue, please include:

1. **Description** of the problem
2. **Steps to reproduce**
3. **Expected behavior** vs. **actual behavior**
4. **ReconX version** (`reconx --version`)
5. **Python version** (`python --version`)
6. **Operating system**
7. **Relevant logs** (use `--verbose` if available)

For **security vulnerabilities**, please email the maintainers directly instead of opening a public issue.

---

*Thank you for contributing to ReconX! Together we make security testing more accessible and effective.* 🙌
