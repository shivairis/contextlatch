# SessionLock — one-command developer workflow
# Requires: existing ./venv (create with: python3 -m venv venv && make install)

PYTHON ?= venv/bin/python

.PHONY: install test replay attack eval ml-status ml-train package clean help

help:
	@echo "make install    - install package + test extras into ./venv"
	@echo "make test       - run all 41 unit/integration tests"
	@echo "make replay     - controlled stolen-cookie replay lab"
	@echo "make attack     - controlled attack lab (9 policy scenarios)"
	@echo "make eval       - local request-time measurement (500 pairs)"
	@echo "make ml-status  - telemetry counts and model state"
	@echo "make ml-train   - train shadow anomaly detector on telemetry"
	@echo "make package    - build wheel and verify all subpackages are included"
	@echo "make run        - start the demo app at http://127.0.0.1:5000"
	@echo "make clean      - remove build artifacts and bytecode"

install:
	$(PYTHON) -m pip install --upgrade '.[test]'

test:
	$(PYTHON) -m unittest discover -s tests -v

replay:
	$(PYTHON) scripts/replay_lab.py

attack:
	$(PYTHON) scripts/attack_lab.py

eval:
	$(PYTHON) scripts/evaluate.py --requests 500

ml-status:
	$(PYTHON) scripts/ml_pipeline.py --status

ml-train:
	$(PYTHON) scripts/ml_pipeline.py --train

package:
	rm -rf build dist
	$(PYTHON) -m pip wheel --no-deps --no-build-isolation -w dist .
	@echo "--- wheel contents:"
	@unzip -l dist/*.whl | grep -E "\.py$$"
	$(PYTHON) -c "import zipfile, glob, sys; names = zipfile.ZipFile(glob.glob('dist/*.whl')[0]).namelist(); required = ['sessionlock/core/policy.py', 'sessionlock/adapters/flask.py', 'sessionlock/ml/detector.py']; missing = [r for r in required if r not in names]; sys.exit('MISSING: %s' % missing) if missing else None; print('package check OK: all subpackages present')"

run:
	$(PYTHON) app.py

clean:
	rm -rf build dist *.egg-info
	find . -name '__pycache__' -type d -not -path './venv/*' -exec rm -rf {} +
	find . -name '*.pyc' -not -path './venv/*' -delete
