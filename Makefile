.PHONY: up down logs tidy run test opa-test check

up:
	docker compose up -d
	@echo "Keycloak: http://localhost:8080 (admin/admin)  OPA: http://localhost:8181"

down:
	docker compose down

logs:
	docker compose logs -f keycloak opa

tidy:
	go mod tidy

run:
	go run ./cmd/api

test:
	go vet ./...
	go test ./... -race -count=1

opa-test:
	docker run --rm -v $(PWD)/policies:/policies:ro openpolicyagent/opa:latest test /policies -v

check: test opa-test
