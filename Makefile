.PHONY: help install test run-demo start-elk seed-es start-receiver run-mcp clean

help:
	@echo "=========================================================================="
	@echo " ORIGINTRACE PLATFORM CLI - AUTOMATION & DEMONSTRATION TARGETS"
	@echo "=========================================================================="
	@echo "  make install        : Install dependencies"
	@echo "  make test           : Run the unit test suite"
	@echo "  make run-demo       : Observe a process, POST it to the receiver, commit a local fix branch"
	@echo "  make start-elk      : Spin up Elasticsearch & Kibana stack via Docker Compose"
	@echo "  make seed-es        : Index incidents from the receiver store into Elasticsearch"
	@echo "  make start-receiver : Start FastAPI Falco webhook receiver server"
	@echo "  make run-mcp        : Launch JSON-RPC MCP server for AI Coding Agents"
	@echo "=========================================================================="

install:
	pip install -r requirements.txt

test:
	python -m unittest discover -s tests -v

run-demo:
	python demo_attack_to_patch.py --local-branch

start-elk:
	docker compose -f docker-compose.elk.yml up -d

seed-es:
	python kibana/seed_elasticsearch.py

start-receiver:
	uvicorn origintrace_core.receiver:receiver_app --host 0.0.0.0 --port 9000 --reload

run-mcp:
	python mcp_server/server.py

clean:
	rm -rf .origintrace_data .pytest_cache security/semgrep/synthesized/
