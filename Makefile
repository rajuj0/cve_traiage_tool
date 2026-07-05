.PHONY: help install test run demo table clean

help:
	@echo "make install  - install the package (editable) + dev deps"
	@echo "make test     - run the offline pytest suite"
	@echo "make run      - triage testdata/input.csv -> JSON on stdout (live APIs)"
	@echo "make table    - triage testdata/input.csv -> table (live APIs)"
	@echo "make demo     - table without NVD severity (fast, fewer network calls)"

install:
	python3 -m pip install -e ".[dev]"

test:
	python3 -m pytest -q

run:
	python3 -m cve_triage triage --input testdata/input.csv --format json

table:
	python3 -m cve_triage triage --input testdata/input.csv --format table

demo:
	python3 -m cve_triage triage --input testdata/input.csv --format table --no-severity

clean:
	rm -rf .pytest_cache **/__pycache__ *.egg-info build dist
