VENV ?= .venv
BIN := $(VENV)/bin
LAB_URL ?= http://127.0.0.1:5013/graphql
OUT ?= out

.PHONY: install test lab lab-down lab-local wait-lab scan-lab authz-demo

install:
	python3 -m venv $(VENV)
	$(BIN)/pip install -e ".[dev]"

test:
	$(BIN)/pytest -q

lab:
	docker compose -f lab/docker-compose.yml up -d
	@$(MAKE) --no-print-directory wait-lab

lab-down:
	docker compose -f lab/docker-compose.yml down

lab-local:
	./lab/run_dvga_local.sh

wait-lab:
	@for i in $$(seq 1 60); do \
	  curl -fs -o /dev/null -X POST -H 'Content-Type: application/json' \
	    -d '{"query":"{__typename}"}' $(LAB_URL) && echo "lab ready: $(LAB_URL)" && exit 0; \
	  sleep 1; \
	done; echo "lab did not answer on $(LAB_URL)" >&2; exit 1

scan-lab:
	@mkdir -p $(OUT)
	$(BIN)/gqlstrike scan --url $(LAB_URL) --no-ai \
	  --output $(OUT)/scan-report.md --json-out $(OUT)/scan-findings.json

authz-demo:
	@mkdir -p $(OUT)
	$(BIN)/python examples/lab_server.py --policy open_node --port 4000 & \
	pid=$$!; sleep 1; \
	$(BIN)/gqlstrike authz --url http://127.0.0.1:4000/graphql \
	  --identity alice="Authorization: Bearer token-alice" \
	  --identity bob="Authorization: Bearer token-bob" \
	  --output $(OUT)/authz-report.md --json-out $(OUT)/authz-findings.json \
	  --sarif-out $(OUT)/authz.sarif; \
	rc=$$?; kill $$pid; exit $$rc
