ruff check . --fix
ruff format .
ruff check .
ruff format --check .
pytest -v
bandit -r . -x ./.venv,./tests 