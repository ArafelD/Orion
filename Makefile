SHELL := /bin/bash
export LAB_UID := $(shell id -u)
export LAB_GID := $(shell id -g)
COMPOSE ?= docker compose
PY ?= python3

.DEFAULT_GOAL := help
.PHONY: help setup offline test dirs build up scan lab report ps logs down nuke clean

help: ## mostra esta ajuda
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS=":.*?## "}{printf "  \033[36m%-10s\033[0m %s\n", $$1, $$2}'

setup: ## (sem Docker) cria .venv e instala dependências
	$(PY) -m venv .venv && .venv/bin/pip install -q -r requirements-dev.txt

offline: ## (sem Docker) roda o fluxo completo com sensores simulados localmente
	PYTHONPATH=src $(PY) -m labtk all --offline

test: ## roda a suíte de testes
	PYTHONPATH=src $(PY) -m pytest -q

dirs:
	@mkdir -p output/events output/raw

build: dirs ## constrói as imagens
	$(COMPOSE) build

up: build ## sobe alvos, sensores e Elastic Stack (Kibana em http://127.0.0.1:5601)
	$(COMPOSE) up -d
	@echo "Kibana: http://127.0.0.1:5601  (aguarde 1-2 min na primeira subida)"

scan: dirs ## roda o Nmap (rede isolada) contra os alvos fictícios
	$(COMPOSE) run --rm scanner

lab: scan ## executa o cenário completo e gera output/report.md
	$(COMPOSE) run --rm oriontk all

report: ## imprime o relatório gerado
	@cat output/report.md

ps: ## estado dos containers
	$(COMPOSE) ps

logs: ## logs do Logstash
	$(COMPOSE) logs -f logstash

down: ## derruba o laboratório (mantém os dados do Elasticsearch)
	$(COMPOSE) down

nuke: ## derruba tudo, apaga volumes e arquivos gerados
	$(COMPOSE) down -v --remove-orphans
	rm -f output/events/*.jsonl output/raw/* output/report.md

clean: ## apaga apenas os arquivos gerados em output/
	PYTHONPATH=src $(PY) -m oriontk clean
