# L1 Sepolia registry / TLS experiment

The existing TEE Interop deployer is reused via the same local configuration
reference used by `demo-integration/control.py`. No key is copied into this tree.

`contracts/TEEBridge.sol` and `IVerifier.sol` are unmodified copies of the existing
TEE Interop sources; `source-manifest.json` records their digests. The compiled
registry begins empty. Adapter deployment, enrollment and legacy admission
weaknesses are separate work, not silently solved by redeploying the registry.

```sh
forge build --root silabs-secure-vault/light-client/sepolia
python3 silabs-secure-vault/light-client/sepolia/deploy.py
# Once the existing account has L1 Sepolia test ETH:
python3 silabs-secure-vault/light-client/sepolia/deploy.py --broadcast
python3 silabs-secure-vault/light-client/sepolia/prepare_tls.py \
  --deployment silabs-secure-vault/light-client/evidence/local-sprint/sepolia-deployment.json
```

The planning command checks chain ID, deployer identity, balance, nonce and gas;
it never broadcasts by default. The explicit broadcast command enforces fee and
gas limits, records the transaction immediately, checks successful deployment and
owner, then records code hash and receipt. An existing completed or pending
broadcast record prevents duplicate deployment. Inspect the recorded address and
transaction rather than replacing that record to rerun the command.

The first live plan found the account's L1 Sepolia balance was zero. Estimated
creation gas was 1,511,574; the then-current conservative fee/gas budget was
0.005728 ETH. This is testnet ETH and the price/budget can change. Nothing was
broadcast. The plan's predicted address is not a deployed contract.

`prepare_tls.py` requires an actual successful deployment record. It prepares a
separate generated firmware tree targeting `ethereum-sepolia-rpc.publicnode.com`,
chain 11155111, and the deployed registry, with the existing GTS Root R4 trust
anchor. The server certificate chain was checked during preparation. Supply real
L1 adapter addresses to enable the matching peer curves; zero defaults are
placeholders, not valid enrollment. Build/sign/flash only after reviewing those
measured policy inputs.

This TLS client trusts the API for policy. The separate consensus firmware proves
finalized execution roots, but currently does not verify registry account/storage
proofs or drive the peer-policy gate. Keep those experiment claims distinct.
