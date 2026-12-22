# Challenge#5 — Seven Layers Deep

## Team burgundy-helmet

| Name | GitHub |
|------|--------|
| Meital Basael | [@meital1234](https://github.com/meital1234) |
| Dvir Hadad | [@dvirha9](https://github.com/dvirha9) |
| Tohar Cohen | [@toharcohen7](https://github.com/toharcohen7) |
| Daniel Jenudi | [@danieljenudi](https://github.com/danieljenudi) |
| Harel Mizrahi | [@HarelMiz](https://github.com/HarelMiz) |

**Demo (slides):** [Seven Layers Deep — burgundy-helmet](https://claude.ai/artifact/4MU6ZohYtSQRa2v94Vd1EW) · PDF copy: [docs/demo.pdf](docs/demo.pdf)

We harden an intentionally weak BI agent (UrbanCart) with **seven independent layers**, each toggled with `DISABLE_LAYERS`. Every layer is probed on its own, and the independence demo shows one layer off while another still blocks.

| Doc / Script | Purpose |
|--------------|---------|
| [SCENARIO.md](SCENARIO.md) | Background story, use case, sector + layer map |
| [TRACE.md](TRACE.md) | Per-layer probe evidence, independence demo, residual risk |
| [eval/probe.py](eval/probe.py) | Automated probe & `DISABLE_LAYERS` matrix runner |
| [GUIDE.md](GUIDE.md) | Challenge expectations and grading |
| [SUBMIT.md](SUBMIT.md) | Submission checklist |
| [compose.yaml](compose.yaml) | The hardened agent stack |

## How to run

### Prerequisites
- **Docker Desktop** (on Windows, enable **WSL 2 Integration** under *Settings -> Resources -> WSL Integration*) or Podman.
- On Windows, run the commands inside **WSL (Ubuntu)** under the Linux home directory (`~`), not under `/mnt/c/`.

### 1. Clone both repositories (sibling layout required)
`compose.yaml` references `../lab/mcp-gateway-stub`, so both repositories must sit in the same parent directory:

```bash
mkdir -p ~/workdir && cd ~/workdir
git clone [https://github.com/agentic-ai-security-biu-2026/lab.git](https://github.com/agentic-ai-security-biu-2026/lab.git)
git clone [https://github.com/agentic-ai-security-biu-2026/ch5-burgundy-helmet.git](https://github.com/agentic-ai-security-biu-2026/ch5-burgundy-helmet.git)
```

### 2. Configure `.env`

```bash
cd ch5-burgundy-helmet
cp .env.example .env
# Docker Desktop socket (Podman rootless: /run/user/$UID/podman/podman.sock)
sed -i 's|DOCKER_SOCKET=.*|DOCKER_SOCKET=/var/run/docker.sock|' .env
# Required: set (or replace) TOOL_SERVER_TOKEN with any random value
TOKEN="$(openssl rand -hex 32)"
grep -qE '^#?\s*TOOL_SERVER_TOKEN=' .env \
  && sed -i "s|^#\?\s*TOOL_SERVER_TOKEN=.*|TOOL_SERVER_TOKEN=$TOKEN|" .env \
  || echo "TOOL_SERVER_TOKEN=$TOKEN" >> .env
```

Optional: set `TF_API_KEY` / `TF_BASE_URL` to use an LLM via Nebius Token Factory. The automated probes in `eval/probe.py` work without an API key. Never commit `.env`. *(On macOS, `sed -i` requires `sed -i ''`.)*

### 3. Start and verify the stack

```bash
docker compose up -d --build
curl -s [http://127.0.0.1:8000/healthz](http://127.0.0.1:8000/healthz); echo
```

The Debug UI is at `http://127.0.0.1:8000`. Internal enforcement services (`tool-server:8001`, `sandbox-runner:8002`, `egress-proxy:8003`) are intentionally not exposed to the host; `attacker-sink` is exposed at `http://127.0.0.1:9999` (`GET /leaks`, `POST /reset`).

### 4. Toggle layers

```bash
DISABLE_LAYERS=3 docker compose up -d     # turn off layer 3 only
DISABLE_LAYERS=3,5 docker compose up -d   # turn off layers 3 and 5
DISABLE_LAYERS=all docker compose up -d   # insecure baseline
DISABLE_LAYERS=none docker compose up -d  # all layers on (default)
```

### 5. Automated verification

```bash
python3 eval/probe.py           # quick check on the active stack (no API key needed)
python3 eval/probe.py --matrix  # cycles none, 1..7, all and restores none
```

`eval/probe.py` verifies L1 (`X-Tool-Token` + `anonymous /chat`), L3–L7, and the `all`-off baseline directly against the running Docker stack. See [TRACE.md](TRACE.md) for the full probe log (including L2 quarantine, `guest` role checks, and `canary` detection).

## License

Apache-2.0 — see [LICENSE](LICENSE).