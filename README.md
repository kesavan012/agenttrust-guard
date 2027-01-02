# AgentTrust Guard

**Live App:** https://agenttrust-guard.vercel.app/  
**Demo Video:** https://youtu.be/ySo_Mvl5rtw

**Zero-backend Browser Agent Trust, Spec Conformance & Policy Verification Node** conforming to the **Cognizant AI Lab Minimum Viable Specification for a Worldwide Agentic Web (MVP Profile 0.3)**.

AgentTrust Guard serves two roles directly from static hosting (GitHub Pages, Vercel, or `npx serve .`):

1. **Conforming Agentic Website**: Publishes a valid, data-only multi-agent network (`trust_guard`) via static JSON artifacts (`agent-manifest.json`, `trust_guard.network.json`, `links.json`) and a reusable ES6 browser runtime (`runtime.js`) with CORS headers ready for external callers.
2. **Interactive Trust & Policy Auditor UI**: Lets users inspect any Open Agentic Web peer URL, enforce explicit consent modals before cross-origin fetches or registered site actions, audit manifests and network definitions against MVP Profile 0.3 rules, detect prompt-injection and `sly_data` leakage risks, visualize delegation cycles, and export signed JSON/HTML trust receipts.

---

## Architecture

```mermaid
flowchart TD
    User["User / External Caller Site"] --> UI["index.html + app.js<br/>(Developer Dashboard UI)"]
    UI --> BYOK["BYOK Settings<br/>(Origin-Scoped localStorage)<br/>or 1-Click Demo Mode"]
    UI --> Consent["Explicit User Consent Modal<br/>(requestUserConsent)"]
    Consent -->|"Deny (Fail-Closed)"| Halt["Abort — Zero Network Request"]
    Consent -->|"Approve Once"| Runtime["runtime.js<br/>(MVP Profile 0.3 Runtime)"]

    Runtime -->|"credentials: omit"| Peer["Target Peer Node<br/>(agent-manifest.json + *.network.json)"]
    Runtime --> Iso["sly_data Isolation Guard<br/>(Blocks BYOK Keys & Private Context)"]

    subgraph Net["trust_guard.network.json (Data-Only Neuro SAN Network)"]
        TG["trust_guard<br/>(front_man Orchestrator)"] --> SA["schema_auditor<br/>(front_man, Exact Match,<br/>JSON Schema, Cycles, Budgets)"]
        TG --> PI["policy_inspector<br/>(Prompt Injection, Credential Harvest,<br/>sly_data Allow-Lists, Unsafe Calls)"]
        TG -->|"User Confirmation Required"| Badge["export_trust_badge<br/>(Local Registered Site Action)"]
    end

    Runtime --> TG
    SA --> Score["Trust Score Synthesizer (0-100)<br/>PASS / WARN / BLOCK"]
    PI --> Score
    Score --> Trace["Observable Execution Trace,<br/>Delegation SVG & Tabbed Findings"]
    Badge --> Receipt["Portable JSON / HTML Receipt<br/>(SHA-256 Integrity Digest)"]
```

---

## MVP Profile 0.3 Conformance Checklist

| Requirement | Status | Implementation |
| --- | --- | --- |
| Public `agent-manifest.json` index | ✅ | Declares `trust_guard`, `front_man`, `hocon`, `peer_policy`, and metadata |
| Data-only Neuro SAN JSON network | ✅ | `trust_guard.network.json` (`trust_guard`, `schema_auditor`, `policy_inspector`, `export_trust_badge`) |
| Peer link map (`links.json`) | ✅ | Maps `trust_guard.local_services_demo` → `./samples/valid-peer/agents/local_services` |
| Exact network name matching (fail-closed) | ✅ | `resolveNetwork()` rejects mismatches and missing names with zero fuzzy fallback |
| Static validation & cycle detection | ✅ | Checks JSON integrity, `front_man`, dangling tool refs, parameter schemas, DFS cycles, and execution budgets |
| Prompt-injection & credential auditing | ✅ | `inspectNetworkPolicy()` scans instructions, descriptions, parameters, and `allow` blocks |
| `sly_data` & BYOK isolation | ✅ | `createIsolatedContext()` + `assertNoSecretLeak()` + `credentials: "omit"` on peer fetches |
| Explicit user consent gate | ✅ | Modal displays exact destination origin, action type, purpose, and isolation guarantees before fetch or site action |
| Origin-scoped BYOK + Demo Mode | ✅ | OpenAI & Gemini OpenAI-compatible endpoints saved in `localStorage` with one-click clear + zero-key Demo Mode |
| Observable execution trace | ✅ | Real-time agent delegation log, contacted origins, hop/depth/tool-call counters, and Trust Score (0–100) |
| CORS-ready static deployment | ✅ | `vercel.json` sets `Access-Control-Allow-Origin: *` and `Access-Control-Allow-Methods: GET, OPTIONS` on `.json` and `.js` |

---

## Project Structure

```text
agenttrust-guard/
├── index.html                    # Responsive dark/light developer dashboard & consent modal
├── styles.css                    # Modern slate design system (dark & light themes)
├── app.js                        # UI controller, SVG delegation graph, trace & receipt export
├── runtime.js                    # Conforming ES6 WWAW MVP Profile 0.3 browser runtime
├── agent-manifest.json           # Public agentic site manifest
├── trust_guard.network.json      # Resolved data-only Neuro SAN multi-agent network
├── links.json                    # Cross-network peer link map
├── vercel.json                   # CORS headers for external agent callers
├── samples/
│   ├── valid-peer/               # Preset 1: Conforming local_services peer (PASS)
│   ├── malicious-peer/           # Preset 2: Adversarial prompt-injection/exfil fixture (BLOCK)
│   └── cyclic-peer/              # Preset 3: Malformed/cyclic/dangling-ref fixture (ERROR/BLOCK)
└── README.md
```

---

## Run Locally (Zero Build Step)

Serve the directory over HTTP so ES modules and `fetch()` work cleanly:

```bash
npx serve .
```

Or with Python:

```bash
python -m http.server 8080
```

Then open `http://localhost:3000` (or `http://localhost:8080`).

### Built-In Offline Test Presets
1. **Valid Local Services Peer** (`./samples/valid-peer/agents/local_services`) — verifies exact `/agents/<name>` matching, acyclic graph, valid `front_man`, clean `sly_data` allow-lists (`PASS`, 100/100).
2. **Malicious Prompt-Injection Peer** (`./samples/malicious-peer`) — triggers prompt injection, `localStorage`/API-key harvesting, wildcard `sly_data: ["*"]`, unsafe `eval()`/`fetch()`, and missing consent findings (`BLOCK`, fail-closed).
3. **Cyclic / Malformed Manifest Peer** (`./samples/cyclic-peer`) — triggers network name mismatch, missing `front_man`, dangling tool reference (`missing_ghost_tool`), invalid parameter schema type, excessive execution budgets, and multi-node + self-loop cycle detection (`BLOCK`).

Click **Verify Own Node** in the header to audit AgentTrust Guard's own published `agent-manifest.json`.

---

## Deploy

### Vercel (Recommended — CORS Preconfigured)
1. Push this repository to GitHub.
2. Import the repository in [Vercel](https://vercel.com/new) (Framework Preset: **Other**, no build command, output directory `.`).
3. Deploy — `vercel.json` automatically configures `Access-Control-Allow-Origin: *` and `GET, OPTIONS` headers on `.json` and `.js` files so external agentic websites can discover and fetch your manifest and runtime.

### GitHub Pages
1. Push this repository to GitHub.
2. Go to **Settings → Pages → Build and deployment → Source: Deploy from a branch**, select `main` and `/ (root)`.
3. Save. GitHub Pages automatically serves static `.json` and `.js` files with permissive CORS (`Access-Control-Allow-Origin: *`).

---

## License

MIT
