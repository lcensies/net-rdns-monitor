.PHONY: up down restart logs logs-tracee dashboard dashboard-1h connections deps

COMPOSE = docker compose
PY      = python3

# ── Stack ─────────────────────────────────────────────────────────────────────

up:
	$(COMPOSE) up -d
	@echo "Waiting for Loki..."
	@until curl -sf http://localhost:3101/ready >/dev/null 2>&1; do sleep 1; done
	@echo "Ready. Run: make dashboard"

down:
	$(COMPOSE) down

restart: down up

logs:
	$(COMPOSE) logs -f --tail=50

logs-tracee:
	$(COMPOSE) logs -f --tail=50 netmon-tracee

# ── Tools ─────────────────────────────────────────────────────────────────────

dashboard:
	$(PY) dashboard.py

dashboard-1h:
	$(PY) dashboard.py --lookback 3600

connections: up
	$(PY) connections.py

connections-1h: up
	$(PY) connections.py --lookback 3600

# ── Setup ─────────────────────────────────────────────────────────────────────

deps:
	pip install rich requests urllib3
