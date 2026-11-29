# Selected V4 run evidence

The experiment manifest `../../config/experiment.json` selects
`live-v4-20260924.json` as the three-participant Sepolia run. Run
`python3 tools/verify.py --json .local/verification.json` from the repository
root to replay its selected evidence. The saved reviewer report
`reviewer-offline-v4-display-20260925.json` is a dated observation, not a
substitute for running the checker.

| Evidence | Files in this directory | What it supports |
| --- | --- | --- |
| Selected interaction | `live-v4-20260924.json` | Participants, peer directions, claims, scope actions, parcels and graffiti references |
| Raw admission and measurements | `dstack-measured-*`, `pixel-measured-*`, `silabs-measured-*`, `silabs-time-ordered-admissions-v4.json` | Selected identity/policy replay; source-to-running-binary reconciliation is a separate missing check |
| Historical chain view | `live-v4-chain-archive-*.json` | Consistency of supplied RPC responses; not independent canonical inclusion |
| Independent claimant | `pixel-independent-claimant-v4.json` | Wallet, member and Claim binding within the selected archive |
| NFT display | `nft-display-pixel-v4.png`, `nft-display-pixel-v4-observation.json`, `nft-display-pixel-v4-blockscout.json` | Host-observed explorer rendering and API response |

The manifest carries exact SHA-256 selectors for required records. Some
files support optional or later checks and are not selected by the default
command. The repository's historical `data/index.json` does not inventory this
run directory.
