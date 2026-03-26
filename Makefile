.PHONY: install run test

install:
	python3 -m venv .venv
	. .venv/bin/activate && python -m pip install --upgrade pip
	. .venv/bin/activate && python -m pip install -r requirements.txt

run:
	. .venv/bin/activate && uvicorn app.main:app --host 127.0.0.1 --port 8000

dev:
	. .venv/bin/activate && uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload

test:
	. .venv/bin/activate && pytest -q
