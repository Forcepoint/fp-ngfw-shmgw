VENV := shmgw-dev-venv

$(VENV)/bin/activate:
	python3 -m venv $(VENV)

venv: $(VENV)/bin/activate
	$(VENV)/bin/pip install -r build-requirements.txt

DEV_HOST ?= localhost
DEV_PORT ?= 5000
run-dev-server: venv
	cd src/ && ../$(VENV)/bin/flask --app shmgw run --debug \
	--host $(DEV_HOST) --port $(DEV_PORT)

clean:
	rm -rf $(VENV)

tests: venv
	cd src/ && ../$(VENV)/bin/python -m pytest -s --cov=scanners.threat_protection \
	--cov=shm --cov=shm_response --cov-fail-under=90

pylint: venv
	cd src/ && ../$(VENV)/bin/pylint --output-format=colorized \
	--disable=C0114,C0116,W0107 --fail-under=9.5 \
	--ignore-patterns="test_.*\.py",".#*" .

.PHONY: tests clean pylint run-dev-server
