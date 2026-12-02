# Zero-Trust Auth Proxy (`v1.0.0`)

![Node.js](https://img.shields.io/badge/Node.js-22%2B%20SQLite%20WAL-339933?style=for-the-badge&logo=nodedotjs&logoColor=white)
![Zero Trust](https://img.shields.io/badge/Zero%20Trust-PEP%20%2F%20PDP%20RBAC-22D3EE?style=for-the-badge)
![Crypto](https://img.shields.io/badge/Auth-scrypt%20%2B%20HS256%20JWT-10B981?style=for-the-badge)
![Docker](https://img.shields.io/badge/Docker-Non--Root%20Read--Only-2496ED?style=for-the-badge&logo=docker&logoColor=white)
![Kubernetes](https://img.shields.io/badge/Kubernetes-Hardened%20Manifests-326CE5?style=for-the-badge&logo=kubernetes&logoColor=white)

A production **Zero-Trust Policy Enforcement Point (PEP) & Policy Decision Point (PDP)** gateway backed by **Node 22 native SQLite WAL**, **scrypt identity verification**, **HS256 JWT / constant-time API key auth**, **device posture attestation**, **default-deny RBAC routing**, and a live interactive policy simulator & audit console.

## Live Demo & Screenshots

![Zero-Trust Gateway Console Screenshot](docs/screenshot.png)

<details>
<summary>Watch Live Policy Simulation, Device Attestation Denial & SQLite Audit Walkthrough (GIF)</summary>

![Zero-Trust Gateway Live Demo](docs/demo.gif)

</details>

## Architecture

```mermaid
flowchart LR
  Client["Client / Service Caller"] -->|Bearer JWT + X-Device-Posture| Edge["Express 5 Edge + Helmet CSP + Rate Limiter"]
  Edge --> Auth["scrypt / HS256 / timingSafeEqual Identity Verifier"]
  Auth --> PDP["Zero-Trust Policy Decision Point (Default Deny)"]
  PDP -->|SQLite Policies & Audit Log| DB[("Node 22 SQLite WAL")]
  PDP -->|401 / 403 Blocked + Audited| Client
  PDP -->|200 Verified + Identity Headers| Internal["Protected /api/internal/* or UPSTREAM_TARGET_URL"]
```

## Security Controls

- **Default-Deny Gateway**: Requests without a matching enabled route policy, verified JWT/API-key identity, permitted RBAC role, or required `X-Device-Posture: managed-verified` attestation are rejected at the edge and logged.
- **Zero Hardcoded Secrets**: Operator passcodes and signing keys load from environment variables (or secure `crypto.randomBytes` boot fallbacks). Credentials hash with per-user 16-byte salted `crypto.scryptSync`.
- **Forensic Audit Trail**: Every login attempt, simulation, and `/api/internal/*` traversal records actor, role, device posture, decision (`ALLOW_VERIFIED`, `DENY_RBAC_FORBIDDEN`, `DENY_DEVICE_POSTURE`), and IP to SQLite WAL.

## Quick Start

### 1. Local Development (Node 22+)

```bash
cp .env.example .env
npm install
npm test
npm start
```

### 2. Docker (`--read-only` Non-Root)

```bash
docker compose up --build -d
```

Or run standalone container cleanly:

```bash
docker build -t zero-trust-auth-proxy:v1.0.0 .
docker run -d --name zt-proxy \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --tmpfs /app/data:rw,uid=1000,gid=1000 \
  --env-file .env \
  -p 8080:8080 \
  zero-trust-auth-proxy:v1.0.0
```

### 3. Kubernetes, Render & Ubuntu VM

```bash
kubectl apply -f k8s/
sudo bash deploy/vm/bootstrap.sh
```

Render blueprint included in [`render.yaml`](render.yaml).
