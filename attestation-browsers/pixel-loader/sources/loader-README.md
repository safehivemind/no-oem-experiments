# Measured WASM loader — dstack base/workload split, on a phone

Run **dynamic workloads on the attested Pixel without reflashing the APK.**

The Pixel appliance proves *which code runs* by measuring the whole system
partition into `verifiedBootHash` (see `../`). That's static — changing behavior
means reflashing. This splits it the way dstack splits a TDX node:

| dstack (TDX) | this loader |
|---|---|
| `dstack-os` base image → **MRTD** | loader APK + `engine.wasm` → **`verifiedBootHash`** (fixed, allow-listed) |
| compose workload → **app-id** | `.js` workload → **`sha256(W)`** |
| measurement extended into **RTMR**, in the quote | `sha256(W)` placed in the **attestation challenge**, Titan-M2-signed |
| KMS derives app-keys from app-id | loader derives per-workload key = **HMAC(kdfRoot, sha256(W))** |
| swap compose, same base | swap `.js`, same APK — **no reflash** |

## Shape

Two interpreters stack so the workload is always *data*, never OS-executed code:

```
Chicory (pure-JVM wasm interpreter)   <- the only thing that "runs"; in the APK
  └─ engine.wasm (QuickJS, wasm32-wasi, NO SIMD)   <- fixed engine, measured TCB
       └─ workload.js (raw JavaScript)             <- dynamic, pushed at runtime
```

- **The loader is the entire TCB** — `LoaderActivity` + `WasmRuntime` + Chicory +
  `engine.wasm`. Audit it once; workloads are then just `.js` text.
- **No native code is exec'd from writable memory and nothing is JIT'd**, so this
  runs on a locked GrapheneOS device — the constraint that rules out Deno's V8
  and Docker's runc. (Both Chicory and the later perf runtime wasm3 are *non-SIMD*
  interpreters, which is why `engine.wasm` is built without `-msimd128`; Javy's
  stock QuickJS plugin is SIMD-compiled and will not run on either.)
- **Workload id = `sha256(W)` where W is the JS source itself** — not a toolchain
  artifact. Anyone pushes a `.js`; its hash is the identity.
- **Capability surface = two host calls**, the workload's whole outside-world ABI:
  `readInput()` (host input on stdin) and `print(...)` (output on stdout). No
  ambient filesystem, sockets, clock, or env reach the JS. `HostBroker`
  (`sign`/`seal`/`fetch`, gated) attaches as additional engine imports when a
  workload needs them.
- **Hardware-rooted:** the attested key's `challenge = sha256(W) || nonce` is
  signed by Titan M2 at keygen (the RTMR analog), and the loader signs a
  transcript `ECDSA(sha256(W) || input || output)` with that same key — so a
  verifier learns both *which JS ran* and *what it produced*.

## Layout

```
tools/      build_engine.sh + wasi-sdk + quickjs-ng  -> the fixed engine
runtime/    engine.wasm (QuickJS, no-SIMD) — bundled into the APK as an asset
app/        the loader APK (LoaderActivity, WasmRuntime, HostBroker, Keys)
libs/       Chicory jars (pure-JVM wasm: runtime + wasm + wasi + log, 1.7.5)
harness/    runjs — userspace dev loop, same WasmRuntime the APK uses (no device)
workloads/  sum/sum.js, policy/policy.js — raw-JS examples
verifier/   verify_workload.py — off-chain check (loader digest, workload id, transcript sig)
host/       run_workload.sh — build -> install -> push -> run -> pull -> verify
```

## Dev loop (no device)

The runner and workloads are developed/tested entirely in userspace — the engine
is the same wasm the APK runs:

```bash
cd loader
tools/build_engine.sh                              # once: -> runtime/engine.wasm
harness/runjs workloads/sum/sum.js '{"nums":[1,2,3,4]}'      # -> {"sum":10,"count":4}
harness/runjs workloads/policy/policy.js '{"role":"user","amount":500,"hour":12}'
```

`runjs` prints `sha256(W)` — the workload id the device will bind into the
attestation. Iterate here; flash only for the security integration.

## On-device end-to-end

```bash
bash host/run_workload.sh                                    # default: sum.js
bash host/run_workload.sh workloads/policy/policy.js '{"role":"admin"}'
LOADER_HASH=a6f60a72...95a74 bash host/run_workload.sh       # also pin the loader
```

Builds + installs the loader, pushes the `.js`, runs it, and verifies the pulled
cert chain: Google-rooted, `deviceLocked`, `verifiedBootHash` = the loader,
`challenge == sha256(W) || nonce`, and the transcript signature over
`sha256(W) || input || output`. Swap in a different `.js` → a different workload
id, **same loader digest, no reflash.**

## On-chain (next)

`verifyAllowlisted` already returns `userData = challenge`, so the workload id is
present in the verified output. A thin `verifyWorkload(proof, loaderHash,
workloadId)` over it asserts both the loader digest and the workload id; see
`../../bridge-repo` verifier.

## Caveats

- **TCB = loader + Chicory + engine.wasm.** A workload reaches only `readInput`/
  `print` (plus whatever `HostBroker` later grants).
- **Confidentiality is edge-grade:** the workload runs in normal-world LPDDR5.
  Integrity/identity of `W` is hardware-rooted; secrecy of its data sits at the
  PoP-packaging ceiling (no transparent memory encryption on Tensor G1) — the
  software MEE (`mee/`) is the response to that.
- **Determinism:** `Date` and `Math.random` are reachable (QuickJS builtins). The
  attestation binds the exact `input → output`, so this doesn't weaken *what ran*;
  but to make a workload **re-executable by a verifier**, freeze the clock and
  seed the RNG in the engine (a build knob, like Javy's `-C deterministic`).
- **Perf:** double interpretation (Chicory→QuickJS→JS) ≈ 1.8 s cold for a 1.4 MB
  engine. Fine for a decision/transform; for hot paths the plan is wasm3 (native
  interpreter, no JIT) + a cached parsed engine instance.
- Chicory targets Java 11; `d8 --min-api 28` desugars it.
