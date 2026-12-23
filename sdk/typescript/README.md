# Shipyard Core API v1 TypeScript Types

This directory contains **types-only** TypeScript definitions (`core-v1.gen.ts`)
generated deterministically from [`api/openapi/core-v1.yaml`](../../api/openapi/core-v1.yaml).

It intentionally contains **no HTTP client wrapper**, no `fetch` runtime helper,
and no transport or authentication logic.

## Regenerating

From the repository root:

```bash
go run ./cmd/corev1gen
```

## Checking for Drift

```bash
go run ./cmd/corev1gen --check
```

`go test ./pkg/corev1types/... ./cmd/corev1gen/...` also enforces zero drift
against both `pkg/corev1types/types.gen.go` and `sdk/typescript/core-v1.gen.ts`.
