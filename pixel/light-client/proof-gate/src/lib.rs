//! Authenticate one exact account and slot set against a caller-supplied state root.
//!
//! The caller must first obtain this root from a verified finalized Helios
//! consensus update. Passing an RPC-reported root is not a light-client verdict.

pub mod demo_v1;

use alloy::{
    primitives::{Address, B256, U256},
    rpc::types::EIP1186AccountProofResponse,
};
use eyre::{ensure, Result};
use helios_core::execution::proof::{verify_account_proof, verify_storage_proof};

pub fn verify_exact_slots(
    finalized_state_root: B256,
    proof: &EIP1186AccountProofResponse,
    expected_address: Address,
    expected_runtime_hash: B256,
    expected_slots: &[(B256, U256)],
) -> Result<()> {
    ensure!(proof.address == expected_address, "wrong account address");
    ensure!(
        proof.code_hash == expected_runtime_hash,
        "wrong runtime code hash"
    );
    ensure!(
        proof.storage_proof.len() == expected_slots.len(),
        "wrong slot count"
    );
    for (key, value) in expected_slots {
        let matches: Vec<_> = proof
            .storage_proof
            .iter()
            .filter(|p| p.key.as_b256() == *key)
            .collect();
        ensure!(matches.len() == 1, "missing or duplicate expected slot");
        ensure!(matches[0].value == *value, "unexpected slot value");
    }
    verify_account_proof(proof, finalized_state_root)?;
    verify_storage_proof(proof)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    // From Helios 89ac422 tests/testdata/rpc/proof.json and block.json (MIT).
    // This is an Ethereum host fixture, not a Sepolia finality claim.
    fn fixture() -> EIP1186AccountProofResponse {
        serde_json::from_str(include_str!("../testdata/proof.json")).unwrap()
    }
    fn root() -> B256 {
        B256::from_str("0x7b3d5a01f69b7d2ea7479fd7ae35f4bac2700ab6d6d7b4807a7fedf53ced710e")
            .unwrap()
    }
    fn accepted(proof: &EIP1186AccountProofResponse) -> Result<()> {
        let sp = &proof.storage_proof[0];
        verify_exact_slots(
            root(),
            proof,
            proof.address,
            proof.code_hash,
            &[(sp.key.as_b256(), sp.value)],
        )
    }

    #[test]
    fn accepts_verified_account_and_exact_slot() {
        accepted(&fixture()).unwrap();
    }

    #[test]
    fn rejects_wrong_root_address_and_runtime() {
        let proof = fixture();
        let sp = &proof.storage_proof[0];
        assert!(verify_exact_slots(
            B256::ZERO,
            &proof,
            proof.address,
            proof.code_hash,
            &[(sp.key.as_b256(), sp.value)]
        )
        .is_err());
        assert!(verify_exact_slots(
            root(),
            &proof,
            Address::ZERO,
            proof.code_hash,
            &[(sp.key.as_b256(), sp.value)]
        )
        .is_err());
        assert!(verify_exact_slots(
            root(),
            &proof,
            proof.address,
            B256::ZERO,
            &[(sp.key.as_b256(), sp.value)]
        )
        .is_err());
    }

    #[test]
    fn rejects_wrong_missing_or_extra_slot() {
        let proof = fixture();
        let sp = &proof.storage_proof[0];
        assert!(verify_exact_slots(root(), &proof, proof.address, proof.code_hash, &[]).is_err());
        assert!(verify_exact_slots(
            root(),
            &proof,
            proof.address,
            proof.code_hash,
            &[(B256::ZERO, sp.value)]
        )
        .is_err());
        assert!(verify_exact_slots(
            root(),
            &proof,
            proof.address,
            proof.code_hash,
            &[(sp.key.as_b256(), sp.value), (sp.key.as_b256(), sp.value)]
        )
        .is_err());
    }

    #[test]
    fn rejects_tampered_value_and_proof() {
        let mut proof = fixture();
        proof.storage_proof[0].value += U256::from(1);
        assert!(accepted(&proof).is_err());
        let mut proof = fixture();
        proof.account_proof[0] = Default::default();
        assert!(accepted(&proof).is_err());
    }

    #[test]
    fn sepolia_registry_fixture_has_exact_empty_policy() {
        let data: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/sepolia_app_registry.json")).unwrap();
        assert_eq!(data["chain_id"], 11155111);
        let proof: EIP1186AccountProofResponse =
            serde_json::from_value(data["proof"].clone()).unwrap();
        let root = B256::from_str(data["state_root"].as_str().unwrap()).unwrap();
        let address = Address::from_str(data["address"].as_str().unwrap()).unwrap();
        let code_hash = B256::from_str(data["runtime_code_hash"].as_str().unwrap()).unwrap();
        let slots = [
            (
                B256::from_str(
                    "0xad3228b676f7d3cd4284a5443f17f1962b36e491b30a40b2405849e597ba5fb5",
                )
                .unwrap(),
                U256::ZERO,
            ),
            (B256::from(U256::from(1).to_be_bytes()), U256::ZERO),
            (
                B256::from(U256::from(2).to_be_bytes()),
                U256::from_str("0x97883cb4b2f21530277f86490d8881654e36e6aa0000000000000000")
                    .unwrap(),
            ),
        ];
        verify_exact_slots(root, &proof, address, code_hash, &slots).unwrap();
    }

    #[test]
    fn sepolia_bridge_fixture_has_exact_empty_member_policy() {
        use alloy::primitives::keccak256;

        let data: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/sepolia_tee_bridge.json")).unwrap();
        let app: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/sepolia_app_registry.json")).unwrap();
        assert_eq!(data["chain_id"], 11155111);
        assert_eq!(data["block_hash"], app["block_hash"]);
        assert_eq!(data["state_root"], app["state_root"]);
        let proof: EIP1186AccountProofResponse =
            serde_json::from_value(data["proof"].clone()).unwrap();
        let root = B256::from_str(data["state_root"].as_str().unwrap()).unwrap();
        let address = Address::from_str(data["address"].as_str().unwrap()).unwrap();
        let code_hash = B256::from_str(data["runtime_code_hash"].as_str().unwrap()).unwrap();

        let mapping = |position: u64| {
            let mut preimage = [0u8; 64];
            preimage[56..64].copy_from_slice(&position.to_be_bytes());
            keccak256(preimage)
        };
        let member_base = U256::from_be_slice(mapping(3).as_slice());
        let owner = U256::from_str("0x97883cb4b2f21530277f86490d8881654e36e6aa").unwrap();
        let slots = [
            (B256::ZERO, owner),
            (mapping(1), U256::ZERO),
            (mapping(2), U256::ZERO),
            (B256::from(member_base.to_be_bytes()), U256::ZERO),
            (
                B256::from((member_base + U256::from(1)).to_be_bytes()),
                U256::ZERO,
            ),
            (
                B256::from((member_base + U256::from(4)).to_be_bytes()),
                U256::ZERO,
            ),
        ];
        verify_exact_slots(root, &proof, address, code_hash, &slots).unwrap();
    }
}
