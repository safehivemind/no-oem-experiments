# Attestation browsers

Each page here shows one retained attestation object decoded as-is, with notes
on where each field's expected value or authority comes from. Open
[`index.html`](index.html) (the landing page) or any `<platform>/index.html`
directly in a browser. The pages need no server, account or network request.
They show archived evidence and the inspected verifier paths, not a fresh
attestation or a current admission decision.

The landing page is generated from [`catalog.json`](catalog.json), which gives
each page's paper location, prerequisites and check scope. A **native** page
shows a retained sample of the platform's own attestation path; a **companion**
page shows a separate, related experiment and does not stand in for a native
sample. Gap cards list paper cases for which no decodable sample is held and
name the missing input. A diagram of a path is not a captured sample of it.

## Reading a page

1. The paper figure at the top locates the path in the manuscript; an outlined
   panel and the text under the caption qualify the match.
2. The decoded object is on the left. Select a field or nested event to see, on
   the right, its meaning, producer, reference value or predicate, enforcing
   consumer, check status and pinned source excerpt. On a phone, "Read annotation ↓" jumps to the note and
   "↑ Back to selected field" returns. Expand folded bytes or open the raw file
   when the exact value matters.
3. Related objects (certificates, images, event logs, assertions, receipts,
   policy inputs) are shown separately. Their links name specific bindings; they
   do not make all objects one signed statement.
4. The page's `README.md` gives the sample and run, the files and their origins,
   what was excluded, which checks `check.py` executes, which ran only when the
   page was first built, which are source-level only, the negative controls, and
   the remaining gaps.

Row color describes **where an expected value or authority comes from**, in
the RATS terms the paper uses (RFC 9334): purple is a manufacturer
endorsement, green is a reference value derived from software (the note says
whether it is recomputed here), amber is application or owner policy, blue
is a provider claim, and grey is a structural rule, binding, or field with no
separate reference. The small text badge gives the
field's role in the inspected verification path (`trust anchor`, `compared`,
`authenticated`, `unchecked`). Neither color nor badge says this archived sample
passes a present-day policy. A manufacturer-signed report can contain a
measurement whose expected value comes from software, and a valid signature does
not supply a missing manufacturer-to-key binding.

"Check status" says how a note's statement was established: observed bytes,
a check that `check.py` executes, source-level behaviour, a documented
property, or an unresolved boundary. It is unrelated to RATS evidence, which on
these pages is the decoded object itself.

## Layout

```
index.html  catalog.json  verify_all.py  requirements.txt  README.md
common/        page.html (template), lib.py (build helpers), check_page.py (page consistency),
               tree.py (decoder tree helpers), build_index.py, index_template.html, browser_check.js
<platform>/    index.html  build.py  decode.py  check.py  annotations.json  sources.json  README.md
               evidence/  selected public raw objects (files already in ../data/ are linked, not copied)
               decoded/   unchanged decoder output shown on the page
               sources/   hash-pinned documentation and code excerpts the notes quote
               figure/    the paper figure image and figure.json (number, caption, manuscript source)
```

Each `figure/figure.json` records the full version's figure numbering (`full.aux`
of the paper's camera-ready branch, b5386e5). `build.py --paper DIR` still
resolves against the 2026-09-22 manuscript layout
(`reference-scaffold-2026-09-22.aux`) and would restore that draft's numbers.

## Running the checks

From a page directory:

```sh
python3 check.py            # page consistency: hashes, annotation paths, source pins, re-decoding
python3 check.py --crypto   # signatures, chains, hashes, replays, policy predicates, negative controls
```

Or all pages at once, from this directory:

```sh
python3 verify_all.py                   # every page, both modes
python3 verify_all.py pixel6a nxp-ele   # selected ids
python3 verify_all.py --python "$VENV/bin/python" --json results.json
```

`verify_all.py` installs nothing and runs each `check.py` with `python -I`
(isolated mode). Each page and mode gets `pass`, `fail`
(non-zero exit), or `missing-prerequisite` (a pinned package, `openssl` or the
Python version is absent, so the check was not run). Only `pass` counts, and
the exit status is 0 only if every selected check passed. Checking the retained
evidence calls no attestation service.

The baseline check confirms the page agrees with its files; it is not
independent proof of the original capture, a reproducible firmware build,
current revocation or TCB status, or a live service decision. `--crypto`
prints its `not_checked` list; read it.

### Prerequisites

Tested with Python 3.10.12 and OpenSSL 3.0.2. The Apple verifier calls
`openssl verify -no-CAstore`, which needs OpenSSL 3.x. All pins together are in
[`requirements.txt`](requirements.txt). AOSP `avbtool` is included in the Pixel
page directories.

| Page | Python packages | Baseline without packages | `openssl` needed |
| --- | --- | --- | --- |
| [`intel-tdx`](intel-tdx/) | `cryptography==43.0.3` | stdlib | no |
| [`silabs-simg301`](silabs-simg301/) | `cryptography==43.0.3`, `cbor2==5.6.5`, `pycose==1.1.0` | no | no |
| [`silabs-finality`](silabs-finality/) | `cryptography==43.0.3`, `cbor2==5.6.5` | no | no |
| [`stm32u385`](stm32u385/) | `cryptography==43.0.3`, `cbor2==5.6.5` | no | baseline + crypto |
| [`stm32h573`](stm32h573/) | `cryptography==43.0.3`, `cbor2==5.6.5` | no | no |
| [`nxp-ele`](nxp-ele/) | `cryptography==43.0.3`, `ecdsa==0.19.0` | stdlib | baseline + crypto |
| [`pixel6a`](pixel6a/) | `cryptography==43.0.3`, `pyasn1==0.6.3` | stdlib | crypto |
| [`pixel-loader`](pixel-loader/) | `cryptography==43.0.3`, `pycryptodome==3.23.0` | stdlib | crypto |
| [`play-integrity`](play-integrity/) | `cryptography==43.0.3` | stdlib | no |
| [`play-integrity-tdx-relay`](play-integrity-tdx-relay/) | `cryptography==43.0.3` | stdlib | no |
| [`macos-app-attest`](macos-app-attest/) | `cryptography==43.0.3`, `cbor2==5.6.5` | no | crypto |
| [`ios-app-attest`](ios-app-attest/) | `cryptography==43.0.3`, `cbor2==5.6.5` | no | baseline + crypto |
| [`macos-custody`](macos-custody/) | `cryptography==43.0.3`, `cbor2==5.6.5` | no | baseline + crypto |
| [`mac-dstack-transfer`](mac-dstack-transfer/) | `cryptography==43.0.3`, `cbor2==5.6.5`, `eth-abi==6.0.0b1`, `eth-utils==5.3.1`, `eth-keys==0.7.0` | no | crypto |
| [`github-actions`](github-actions/) | `cryptography==43.0.3`, `sigstore==4.2.0` | no | baseline + crypto |

"stdlib" means the baseline runs without any package installed (established by
running it with `python3 -S`); the openssl column by running each check with
`openssl` removed from `PATH`.

## Rebuilding a page

`python3 build.py` in a page directory regenerates `index.html`, `decoded/` and
the `sources/*.html` views from the files there. `python3 build.py --paper DIR`
also re-resolves the figure number, caption and image from the manuscript in
`DIR` (the `.aux` must carry the figure label; if LaTeX is mid-run, let it
finish and rerun). `python3 common/build_index.py` regenerates the landing page.
`node common/browser_check.js <platform>/index.html <out-dir> <prefix>` (with
`playwright-core` on `NODE_PATH` and Chrome at `$CHROME`) clicks every
annotation at 1440 and 390 px, runs the mobile read-note/back journey, checks
links, overflow and that no external request is made, and writes screenshots.
Look at the screenshots; passing the script does not show that a page is legible.
