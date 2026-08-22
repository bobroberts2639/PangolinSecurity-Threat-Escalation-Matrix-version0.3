# Project Tiresias -- Phase 1 harness
#
#   make check          verify the environment and run the test suite
#   make selftest       both synthetic regimes (expect GO and KILL)
#   make zeek           run Zeek over every PCAP in $(PCAP_DIR)
#   make labels         CTU-13 binetflow -> uid label files
#   make features       Zeek logs -> feature Parquet
#   make split          family-disjoint split, frozen, with the leak check
#   make baselines      JA4+ and time-lagged IOC
#   make port-audit     is dst_port behaviour or infrastructure?
#   make ablate         THE destination-IP ablation
#   make writeup        assemble the one-pager from the JSON artefacts
#   make mcfp           discover MCFP captures and attribute families
#   make week1          the whole chain, in order
#
# Nothing here overwrites a frozen split or a committed threshold file. If a
# step refuses to run, that is the design, not a bug -- read the message.

SHELL      := /bin/bash
PYTHON     ?= python3
export PYTHONPATH := src

# --- paths ----------------------------------------------------------------
DATA       ?= data
PCAP_DIR   ?= $(DATA)/pcap
ZEEK_DIR   ?= $(DATA)/zeek
LABEL_DIR  ?= $(DATA)/labels
FEAT_DIR   ?= $(DATA)/features
IOC_DIR    ?= $(DATA)/iocs
SPLIT_DIR  ?= splits/v1
RESULT_DIR ?= results/week1

# --- knobs ----------------------------------------------------------------
SEED           ?= 20260808
TEST_FAMILIES  ?= 5
MIN_FLOWS      ?= 200
K              ?= 10
RESAMPLES      ?= 2000
THRESHOLDS     ?= THRESHOLDS.md
LAG_DAYS       ?= 0 3
BACKGROUND     ?= exclude
# dst_port is DROPPED from the ablated arm by default (see `make port-audit`).
# Set KEEP_PORT=--keep-port to override, and say why in DECISIONS.md.
KEEP_PORT      ?=

FEODO      := $(IOC_DIR)/feodo_ipblocklist.csv
THREATFOX  := $(IOC_DIR)/threatfox.json

MCFP_DIR   ?= $(DATA)/mcfp
MCFP_INDEX ?= $(MCFP_DIR)/index.html
MCFP_ATTRIB?= $(MCFP_DIR)/attribution.json
MCFP_URL   := https://mcfp.felk.cvut.cz/publicDatasets/

.PHONY: help check selftest zeek labels features split baselines ablate writeup \
        week1 iocs scenarios mcfp port-audit clean-derived

help:
	@awk 'NR>1 && /^#/ {sub(/^# ?/,""); print; next} NR>1 {exit}' Makefile

# --------------------------------------------------------------------------
# 0. environment
# --------------------------------------------------------------------------

check:
	@echo "--- interpreter ---"
	@$(PYTHON) -V
	@echo "--- backends ---"
	@$(PYTHON) -c "from tiresias.models import environment_report; print(environment_report())"
	@echo "--- external tools ---"
	@command -v zeek  >/dev/null && zeek --version  || echo "zeek:  NOT FOUND"
	@command -v tshark >/dev/null && tshark -v | head -1 || echo "tshark: NOT FOUND"
	@$(PYTHON) -c "import subprocess,sys; \
	  out=subprocess.run(['zeek','-e','print 1;'],capture_output=True,text=True); \
	  sys.exit(0)" 2>/dev/null || true
	@echo "--- JA4 package ---"
	@zkg list 2>/dev/null | grep -i ja4 || echo "ja4: NOT INSTALLED (zkg install zeek/foxio/ja4)"
	@echo "--- tests ---"
	@$(PYTHON) run_tests.py

selftest:
	@$(PYTHON) -m tiresias.cli selftest --regime behavioural
	@echo
	@$(PYTHON) -m tiresias.cli selftest --regime ioc_only

scenarios:
	@$(PYTHON) -m tiresias.cli ctu13-labels --scenarios 1 2 3 4 5 6 7 8 9 10 11 12 13

# --------------------------------------------------------------------------
# 1. PCAP -> Zeek logs
# --------------------------------------------------------------------------

zeek:
	@mkdir -p $(ZEEK_DIR)
	@shopt -s nullglob; \
	pcaps=($(PCAP_DIR)/*.pcap $(PCAP_DIR)/*.pcapng); \
	if [ $${#pcaps[@]} -eq 0 ]; then \
	  echo "No PCAPs in $(PCAP_DIR). Pull CTU-13 first:"; \
	  echo "  https://www.stratosphereips.org/datasets-ctu13"; exit 1; \
	fi; \
	for pcap in "$${pcaps[@]}"; do \
	  name=$$(basename "$$pcap" | sed 's/\.[^.]*$$//'); \
	  out="$(ZEEK_DIR)/$$name"; \
	  if [ -f "$$out/conn.log" ]; then echo "skip $$name (already processed)"; continue; fi; \
	  echo "zeek -> $$name"; mkdir -p "$$out"; \
	  ( cd "$$out" && zeek -r "$(CURDIR)/$$pcap" LogAscii::use_json=F ) || exit 1; \
	done

# --------------------------------------------------------------------------
# 2. CTU-13 labels
# --------------------------------------------------------------------------
# Expects  $(DATA)/binetflow/<name>.binetflow  next to  $(ZEEK_DIR)/<name>/
# and a  SCENARIO_<name>  variable, or falls back to parsing a trailing number.

labels:
	@mkdir -p $(LABEL_DIR)
	@shopt -s nullglob; \
	for dir in $(ZEEK_DIR)/*/; do \
	  name=$$(basename "$$dir"); \
	  bf=$$(ls $(DATA)/binetflow/$$name.binetflow 2>/dev/null | head -1); \
	  if [ -z "$$bf" ]; then echo "no binetflow for $$name; skipping"; continue; fi; \
	  scenario=$$($(PYTHON) -c "from tiresias.ctu13 import scenario_from_capture_name as f; print(f('$$name') or '')"); \
	  if [ -z "$$scenario" ]; then echo "cannot resolve scenario for $$name (capture dirs are Botnet-42..54 = scenarios 1..13); run ctu13-labels manually"; continue; fi; \
	  echo "labels -> $$name (scenario $$scenario)"; \
	  $(PYTHON) -m tiresias.cli ctu13-labels --binetflow "$$bf" \
	     --zeek-dir "$$dir" --scenario "$$scenario" \
	     --background $(BACKGROUND) --out $(LABEL_DIR)/$$name.csv || exit 1; \
	done

# --------------------------------------------------------------------------
# 3. Zeek -> features
# --------------------------------------------------------------------------

features:
	@mkdir -p $(FEAT_DIR)
	@shopt -s nullglob; \
	for dir in $(ZEEK_DIR)/*/; do \
	  name=$$(basename "$$dir"); \
	  out="$(FEAT_DIR)/$$name.parquet"; \
	  if [ -f "$$out" ]; then echo "skip $$name (already extracted)"; continue; fi; \
	  label_arg=""; \
	  if [ -f "$(LABEL_DIR)/$$name.csv" ]; then \
	    label_arg="--label-file $(LABEL_DIR)/$$name.csv"; \
	  else \
	    echo "  NOTE: no label file for $$name; labelling the whole capture as malicious."; \
	  fi; \
	  echo "features -> $$name"; \
	  $(PYTHON) -m tiresias.cli extract --zeek-dir "$$dir" --capture "$$name" \
	     --out "$$out" $$label_arg || exit 1; \
	done

# --------------------------------------------------------------------------
# 4. IOC feeds
# --------------------------------------------------------------------------
# Needs an abuse.ch Auth-Key: https://auth.abuse.ch/  -> export ABUSECH_KEY=...

iocs:
	@mkdir -p $(IOC_DIR)
	@if [ -z "$$ABUSECH_KEY" ]; then \
	  echo "ABUSECH_KEY not set. Register free at https://auth.abuse.ch/ then:"; \
	  echo "  export ABUSECH_KEY=..."; exit 1; \
	fi
	@echo "Feodo Tracker (recommended list, not aggressive -- recycled IPs cause FPs)"
	curl -fsSL "https://feodotracker.abuse.ch/downloads/ipblocklist.csv" -o $(FEODO)
	@echo "ThreatFox"
	curl -fsSL -H "Auth-Key: $$ABUSECH_KEY" \
	  "https://threatfox-api.abuse.ch/api/v1/" \
	  -d '{"query":"get_iocs","days":30}' -o $(THREATFOX)
	@wc -l $(FEODO) $(THREATFOX)

# --------------------------------------------------------------------------
# 5. split -> baselines -> ablation
# --------------------------------------------------------------------------

split:
	@if [ -f "$(SPLIT_DIR)/split_assignment.csv" ]; then \
	  echo "$(SPLIT_DIR) already frozen. That is deliberate -- regenerating a split"; \
	  echo "after seeing results is how test-set tuning starts. To redo it, pick a"; \
	  echo "new SPLIT_DIR or pass --overwrite manually and log why in DECISIONS.md."; \
	  exit 0; \
	fi
	$(PYTHON) -m tiresias.cli split --features '$(FEAT_DIR)/*.parquet' \
	  --out-dir $(SPLIT_DIR) --n-test-families $(TEST_FAMILIES) \
	  --min-flows $(MIN_FLOWS) --seed $(SEED)

baselines:
	@mkdir -p $(RESULT_DIR)
	@feeds=""; \
	[ -f "$(FEODO)" ]     && feeds="$$feeds --feodo $(FEODO)"; \
	[ -f "$(THREATFOX)" ] && feeds="$$feeds --threatfox $(THREATFOX)"; \
	if [ -z "$$feeds" ]; then \
	  echo "WARNING: no IOC feeds found -- run 'make iocs'. The time-lagged IOC"; \
	  echo "baseline is the one most likely to kill the project; do not skip it."; \
	fi; \
	$(PYTHON) -m tiresias.cli baselines --features '$(FEAT_DIR)/*.parquet' \
	  --split-dir $(SPLIT_DIR) --lag-days $(LAG_DAYS) \
	  --out-dir $(RESULT_DIR) $$feeds

port-audit:
	@mkdir -p $(RESULT_DIR)
	$(PYTHON) -m tiresias.cli port-audit --features '$(FEAT_DIR)/*.parquet' \
	  --split-dir $(SPLIT_DIR) --out $(RESULT_DIR)/port_audit.json

ablate:
	@mkdir -p $(RESULT_DIR)
	$(PYTHON) -m tiresias.cli ablate --features '$(FEAT_DIR)/*.parquet' \
	  --split-dir $(SPLIT_DIR) --out-dir $(RESULT_DIR) \
	  --thresholds $(THRESHOLDS) --seed $(SEED) --k $(K) \
	  --n-resamples $(RESAMPLES) $(KEEP_PORT)

writeup:
	$(PYTHON) -m tiresias.cli writeup \
	  --result $(RESULT_DIR)/ablation_result.json \
	  --split-dir $(SPLIT_DIR) --baselines $(RESULT_DIR)/baselines.json \
	  --out $(RESULT_DIR)/writeup.md

# MCFP capture discovery. Save the index page and any capture pages first:
#   curl -s https://mcfp.felk.cvut.cz/publicDatasets/ > data/mcfp/index.html
mcfp:
	@if [ ! -f "$(MCFP_INDEX)" ]; then \
	  echo "Save the index page first:"; \
	  echo "  mkdir -p $$(dirname $(MCFP_INDEX))"; \
	  echo "  curl -s $(MCFP_URL) > $(MCFP_INDEX)"; exit 1; \
	fi
	@shopt -s nullglob; \
	pages=($(MCFP_DIR)/pages/*.html); \
	$(PYTHON) -m tiresias.cli mcfp --index $(MCFP_INDEX) \
	  $${pages:+--capture-pages "$${pages[@]}"} \
	  $(if $(wildcard $(MCFP_ATTRIB)),--attribution $(MCFP_ATTRIB),) \
	  --out $(MCFP_DIR)/manifest.csv

week1: check zeek labels features split port-audit baselines ablate writeup
	@echo
	@echo "Week 1 chain complete."
	@echo "  verdict : $(RESULT_DIR)/ablation_report.txt"
	@echo "  plot    : $(RESULT_DIR)/ablation.png"
	@echo "  writeup : $(RESULT_DIR)/writeup.md"
	@echo
	@echo "The writeup has the numbers filled in and the interpretation blank."
	@echo "Fill in 'what would change my mind' while you still remember the"
	@echo "judgment calls, and log them in DECISIONS.md."

# Derived artefacts only. Never touches PCAPs, splits or results.
clean-derived:
	rm -rf $(FEAT_DIR) $(LABEL_DIR)
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
