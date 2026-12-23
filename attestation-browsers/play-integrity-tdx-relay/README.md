# Play Integrity decode inside a TDX backend

Companion experiment to `../play-integrity/`. Plain Play Integrity stops at
"our backend asked Google and got this verdict": the verdict JSON is unsigned
and only the linked Cloud project can request it, so nobody else can check
it. As an optional software repair, the demo ran the decoding backend inside a
dstack virtual machine on Intel TDX (Trust Domain Extensions, Intel's
hardware-isolated virtual machines) and sealed its output in a TDX quote, a
report signed on the host by Intel's quoting enclave. The repair is partly
finished. It is not described in the short paper.

`index.html` shows the backend's result (with Google's verdict inside) and
the quote whose report_data seals it.

## Done

- The quote's report_data is SHA-256 of the result bytes, then 32 zero
  bytes; a second quote seals the release statement the result names
  (`check.py --crypto`).
- The quote signature verifies under its embedded attestation key
  (`check.py --crypto`).
- Intel DCAP collateral (which ties the quote key to Intel and reports the
  platform's patch level) gave TCB status UpToDate on 2026-09-27. This is
  recorded in `independent-verification.json` and not rerun.
- APK signing key: the release statement's `key_policy` says a fresh
  non-extractable WebCrypto key was generated inside the VM, used for one
  pinned APK and not persisted or returned.

## Not done

- RTMR3 (the runtime measurement register in which dstack records the app's
  compose hash) is not pinned to a published backend source, so which code
  relayed Google's reply is not verified. The event log was excluded.
- `sources/server-excerpt.ts` is from a local file changed 16 minutes after
  the capture, so it may differ from the code that ran.
- The Cloud credential used to call Google (`PLAY_ACCESS_TOKEN`) sits in the
  workload's environment.
- APK signing key custody: nothing shows the operator could not read the key
  from VM memory or a snapshot (`custody_limit`), and the workload is not
  pinned (`workload_policy`: operator-and-daemon-trusted).

## Files

The evidence is read from `../play-integrity/evidence/`
(`capture-e93114ac.json`, `independent-verification.json`); see that README
for origins. `sources/server-excerpt.ts` is the same pinned excerpt.
`../play-integrity/pi_decode.py` decodes the JSON and the quote. Excluded, as
on the native page: `full-server-evidence.json` and
`server-capture-772f85ac….json`, which carry the VM event log with deploy
records of other apps on the same host.

## Checks

```sh
python3 check.py            # stdlib only
python3 check.py --crypto   # needs cryptography
```

`--crypto` executes report_data = SHA-256(result) || 0^32 and the quote
signature, the same for the release quote over the release statement,
`release_sha256` in the result = SHA-256(statement), MRTD and RTMR0-2 = the
recorded DCAP appraisal, and the recorded verdict = the sealed one. Negative
controls: a sealed result byte flipped, the release statement checked against
the result quote, a report_data byte flipped against the quote signature.

## Rebuild

```sh
python3 build.py
```
