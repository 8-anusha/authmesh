CLUSTER ?= authmesh
IMAGE   ?= authmesh-api:dev
K       := kubectl -n authmesh

.PHONY: fmt lint k8s-monitoring up down logs tidy run test opa-test check test-integration image kind-up kind-down k8s-config k8s-deploy k8s-wait k8s-status k8s-logs k8s-policies k8s-netpol k8s-destroy k8s-metrics k8s-load k8s-load-stop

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

fmt:
	gofmt -w .

lint:
	golangci-lint run

# Needs the compose stack (or any Postgres) running. Uses throwaway schemas.
test-integration:
	AUTHMESH_TEST_DSN=postgres://authmesh:authmesh@localhost:5432/authmesh go test ./internal/audit ./internal/auth -count=1 -v

opa-test:
	docker run --rm -v $(PWD)/policies:/policies:ro openpolicyagent/opa:latest test /policies -v

check: test opa-test

# ---- container image ----
image:
	docker build -t $(IMAGE) .

# ---- Kubernetes (kind) ----
kind-up:
	kind create cluster --config deployments/kind/kind-config.yaml
	kubectl apply -f https://kind.sigs.k8s.io/examples/ingress/deploy-ingress-nginx.yaml
	kubectl -n ingress-nginx rollout status deployment/ingress-nginx-controller --timeout=240s

kind-down:
	kind delete cluster --name $(CLUSTER)

# Source of truth stays in the repo: the realm and policy files become ConfigMaps.
k8s-config:
	kubectl apply -f deployments/kubernetes/00-namespace.yaml
	$(K) create configmap keycloak-realm --from-file=realm-authmesh.json=deployments/keycloak/realm-authmesh.json --dry-run=client -o yaml | kubectl apply -f -
	$(K) create configmap opa-policies --from-file=authz.rego=policies/authz.rego --dry-run=client -o yaml | kubectl apply -f -

k8s-deploy: image k8s-config
	kind load docker-image $(IMAGE) --name $(CLUSTER)
	kubectl apply -f deployments/kubernetes/
	$(K) rollout restart deployment/authmesh-api
	@echo "Deployed. Run 'make k8s-wait', then open http://authmesh.localtest.me:8000/"

k8s-wait:
	$(K) rollout status statefulset/postgres --timeout=180s
	$(K) rollout status deployment/opa --timeout=180s
	$(K) rollout status deployment/keycloak --timeout=420s
	$(K) rollout status deployment/authmesh-api --timeout=300s

k8s-status:
	$(K) get pods,svc,ingress,hpa

k8s-logs:
	$(K) logs deployment/authmesh-api -f

k8s-policies:
	$(K) create configmap opa-policies --from-file=authz.rego=policies/authz.rego --dry-run=client -o yaml | kubectl apply -f -
	$(K) rollout restart deployment/opa

k8s-netpol:
	kubectl apply -f deployments/kubernetes/optional/networkpolicies.yaml

k8s-destroy:
	kubectl delete namespace authmesh

# ---- autoscaling demo ----
k8s-metrics:
	kubectl apply -f https://github.com/kubernetes-sigs/metrics-server/releases/latest/download/components.yaml
	kubectl -n kube-system patch deployment metrics-server --type=json -p '[{"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--kubelet-insecure-tls"}]'
	kubectl -n kube-system rollout status deployment/metrics-server --timeout=180s

k8s-load:
	$(K) run load-1 --image=busybox:1.36 --restart=Never -- sh -c 'while true; do wget -q -O /dev/null http://authmesh-api:8081/healthz; done'
	$(K) run load-2 --image=busybox:1.36 --restart=Never -- sh -c 'while true; do wget -q -O /dev/null http://authmesh-api:8081/healthz; done'
	$(K) run load-3 --image=busybox:1.36 --restart=Never -- sh -c 'while true; do wget -q -O /dev/null http://authmesh-api:8081/healthz; done'
	@echo "Watch with: kubectl -n authmesh get hpa -w"

k8s-load-stop:
	$(K) delete pod load-1 load-2 load-3 --ignore-not-found

# ---- observability ----
k8s-monitoring:
	$(K) create configmap grafana-dashboards --from-file=authmesh.json=deployments/monitoring/authmesh-dashboard.json --dry-run=client -o yaml | kubectl apply -f -
	kubectl apply -f deployments/kubernetes/monitoring/
	$(K) rollout status deployment/prometheus --timeout=180s
	$(K) rollout status deployment/grafana --timeout=240s
	@echo "Grafana:    kubectl -n authmesh port-forward svc/grafana 3000:3000     -> http://localhost:3000 (admin/admin)"
	@echo "Prometheus: kubectl -n authmesh port-forward svc/prometheus 9091:9090 -> http://localhost:9091"
