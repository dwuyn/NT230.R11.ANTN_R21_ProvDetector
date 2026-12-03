PY := .venv/bin/python
UV := uv

.PHONY: setup env test ingest ws12 w10 temporal-w10 cross check variance victim-mode victim-seeds clean-cache

setup:
	$(UV) venv --python 3.12 .venv
	$(UV) pip install --python $(PY) -r requirements.txt

env:
	$(PY) scripts/check_env.py

test:
	$(PY) -m pytest tests/ -q

ingest:
	bash scripts/ingest_all.sh

ws12:
	$(PY) -m src.experiment --train WS12 --test WS12

w10:
	$(PY) -m src.experiment --train W10 --test W10

temporal-w10:
	$(PY) -m src.experiment --train W10 --test W10 --split temporal

ubuntu:
	bash scripts/ingest_ubuntu.sh

cross:
	$(PY) -m src.experiment --train W10 --test WS12
	$(PY) -m src.experiment --train WS12 --test W10

check:
	$(PY) scripts/check_leakage.py experiments/results/cache

variance:
	$(PY) experiments/seed_variance.py experiments/results

victim-mode:
	PYTHONPATH=. $(PY) experiments/victim_mode.py --dataset W10 --depth 5 --seed 20261025 --victim-mode first-benign
	PYTHONPATH=. $(PY) experiments/victim_mode.py --dataset W10 --depth 2 --seed 20261025 --victim-mode first-benign

victim-seeds:
	for seed in 1 2; do \
	  for depth in 2 5; do \
	    PYTHONPATH=. $(PY) experiments/victim_mode.py --dataset W10 --depth $$depth --seed $$seed --victim-mode first-benign; \
	  done; \
	done
	PYTHONPATH=. $(PY) experiments/victim_seed_variance.py

clean-cache:
	rm -rf experiments/results/cache
