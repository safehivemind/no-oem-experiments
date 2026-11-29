//! DemoV1 storage policy read from one Helios-verified finalized state root.
//! Member identity still requires a separate platform evidence verifier.

use alloy::{
    primitives::{keccak256, Address, B256, U256},
    rpc::types::EIP1186AccountProofResponse,
};
use eyre::{ensure, Result};

use crate::verify_exact_slots;

pub struct CategoryPin {
    pub id: B256,
    pub adapter: Address,
    pub adapter_code_hash: B256,
    pub family: B256,
    pub policy: B256,
    pub overall_eligible: bool,
}

pub struct MemberPin {
    pub id: B256,
    pub owner: Address,
    /// Keccak-256 of the category-specific serialized peer identity key.
    pub session_key_hash: B256,
}

pub struct ScopeKeyPin {
    pub scope: B256,
    pub custody_point: [u8; 65],
    pub application_point: [u8; 65],
}

/// Solidity mapping(bytes32 => struct) at a fixed top-level slot.
pub fn mapping_base(key: B256, top_slot: u64) -> U256 {
    let mut preimage = [0u8; 64];
    preimage[..32].copy_from_slice(key.as_slice());
    preimage[56..].copy_from_slice(&top_slot.to_be_bytes());
    U256::from_be_slice(keccak256(preimage).as_slice())
}

fn slot(base: U256, offset: u64) -> B256 {
    B256::from((base + U256::from(offset)).to_be_bytes())
}

pub fn exact_value(proof: &EIP1186AccountProofResponse, key: B256) -> Result<U256> {
    let mut matches = proof.storage_proof.iter().filter(|item| item.key.as_b256() == key);
    let first = matches.next().ok_or_else(|| eyre::eyre!("missing DemoV1 slot"))?;
    ensure!(matches.next().is_none(), "duplicate DemoV1 slot");
    Ok(first.value)
}

pub fn member_policy_slots(category_id: B256, member_id: B256) -> [B256; 10] {
    let category_base = mapping_base(category_id, 2);
    let member_base = mapping_base(member_id, 3);
    [
        slot(U256::from(1), 0),
        slot(category_base, 0), slot(category_base, 1), slot(category_base, 2),
        slot(category_base, 3), slot(category_base, 4),
        slot(member_base, 0), slot(member_base, 1), slot(member_base, 2),
        slot(mapping_base(member_id, 11), 0),
    ]
}

pub fn category_policy_slots(category_id: B256) -> [B256; 6] {
    let category_base = mapping_base(category_id, 2);
    [
        slot(U256::from(1), 0),
        slot(category_base, 0), slot(category_base, 1), slot(category_base, 2),
        slot(category_base, 3), slot(category_base, 4),
    ]
}

/// A preadmission category proof identifies the actual enabled adapter.
/// An RPC-provided address has no authority until both proofs pass.
pub fn verify_category_policy(
    root: B256,
    application_proof: &EIP1186AccountProofResponse,
    adapter_proof: &EIP1186AccountProofResponse,
    application: Address,
    application_code_hash: B256,
    category: &CategoryPin,
) -> Result<()> {
    ensure!(category.id != B256::ZERO && category.adapter != Address::ZERO
        && category.adapter_code_hash != B256::ZERO && category.family != B256::ZERO
        && category.policy != B256::ZERO, "empty category pin");
    let keys = category_policy_slots(category.id);
    let values: Vec<_> = keys.iter().map(|key| exact_value(application_proof, *key))
        .collect::<Result<_>>()?;
    let expected: Vec<_> = keys.iter().copied().zip(values.iter().copied()).collect();
    verify_exact_slots(root, application_proof, application, application_code_hash, &expected)?;
    verify_exact_slots(root, adapter_proof, category.adapter,
        category.adapter_code_hash, &[])?;
    ensure!(values[0] == U256::ZERO, "DemoV1 paused");
    ensure!(values[1] == U256::from_be_slice(category.adapter.as_slice()),
        "wrong category adapter");
    ensure!(values[2] == U256::from_be_slice(category.adapter_code_hash.as_slice()),
        "wrong category adapter code hash");
    ensure!(values[3] == U256::from_be_slice(category.family.as_slice()),
        "wrong category family");
    ensure!(values[4] == U256::from_be_slice(category.policy.as_slice()),
        "wrong category policy");
    let flags = U256::from(if category.overall_eligible { 0x101u64 } else { 0x100u64 });
    ensure!(values[5] == flags, "disabled category or wrong overall policy");
    Ok(())
}

pub fn scope_key_slots(scope: B256) -> [B256; 8] {
    let custody_base = mapping_base(scope, 6);
    let application_base = mapping_base(scope, 7);
    [
        slot(custody_base, 0), slot(custody_base, 1),
        slot(custody_base, 2), slot(custody_base, 3),
        slot(application_base, 0), slot(application_base, 1),
        slot(application_base, 2), slot(application_base, 3),
    ]
}

/// Requires a pinned category, a registered nonrevoked member and a live
/// immutable adapter. `lastChecked` is historical metadata, not a freshness
/// permit; the current admission proof and peer challenge are separate gates.
pub fn verify_member_policy(
    root: B256,
    application_proof: &EIP1186AccountProofResponse,
    adapter_proof: &EIP1186AccountProofResponse,
    application: Address,
    application_code_hash: B256,
    category: &CategoryPin,
    member: &MemberPin,
) -> Result<()> {
    ensure!(category.id != B256::ZERO && member.id != B256::ZERO,
        "empty category or member");
    ensure!(category.adapter != Address::ZERO && category.adapter_code_hash != B256::ZERO
        && category.family != B256::ZERO && category.policy != B256::ZERO,
        "empty pinned category policy");
    ensure!(member.owner != Address::ZERO && member.session_key_hash != B256::ZERO,
        "empty member owner or session key hash");
    let keys = member_policy_slots(category.id, member.id);
    let values: Vec<_> = keys.iter().map(|key| exact_value(application_proof, *key)).collect::<Result<_>>()?;
    let expected: Vec<_> = keys.iter().copied().zip(values.iter().copied()).collect();
    verify_exact_slots(root, application_proof, application, application_code_hash, &expected)?;
    verify_exact_slots(root, adapter_proof, category.adapter,
        category.adapter_code_hash, &[])?;
    ensure!(values[0] == U256::ZERO, "DemoV1 paused");
    ensure!(values[1] == U256::from_be_slice(category.adapter.as_slice()),
        "wrong category adapter");
    ensure!(values[2] == U256::from_be_slice(category.adapter_code_hash.as_slice()),
        "wrong category adapter code hash");
    ensure!(values[3] == U256::from_be_slice(category.family.as_slice()),
        "wrong category family");
    ensure!(values[4] == U256::from_be_slice(category.policy.as_slice()),
        "wrong category policy");
    let expected_flags = U256::from(if category.overall_eligible { 0x101u64 } else { 0x100u64 });
    ensure!(values[5] == expected_flags, "disabled category or wrong overall policy");
    ensure!(values[6] == U256::from_be_slice(member.owner.as_slice()),
        "wrong member owner");
    ensure!(values[7] == U256::from_be_slice(category.id.as_slice()),
        "wrong member category");
    // lastChecked is the low 64 bits; revoked is byte 8. Solidity leaves no
    // authority in the upper unused bytes, so require canonical packing.
    ensure!(values[8] != U256::ZERO && values[8] <= U256::from(u64::MAX),
        "unregistered or revoked member");
    ensure!(values[9] == U256::from_be_slice(member.session_key_hash.as_slice()),
        "wrong admitted peer key hash");
    Ok(())
}

/// Authenticates both public commitments for one scope. This function never
/// treats a ciphertext or caller-supplied point as proof of custody; the caller
/// derives points from a decrypted seed and compares them here.
pub fn verify_scope_keys(
    root: B256,
    application_proof: &EIP1186AccountProofResponse,
    application: Address,
    application_code_hash: B256,
    pin: &ScopeKeyPin,
) -> Result<()> {
    ensure!(pin.custody_point[0] == 4 && pin.application_point[0] == 4,
        "uncompressed scope points required");
    ensure!(pin.custody_point != pin.application_point,
        "custody and application points must differ");
    let keys = scope_key_slots(pin.scope);
    let values: Vec<_> = keys.iter().map(|key| exact_value(application_proof, *key)).collect::<Result<_>>()?;
    let expected: Vec<_> = keys.iter().copied().zip(values.iter().copied()).collect();
    verify_exact_slots(root, application_proof, application, application_code_hash, &expected)?;
    ensure!(values[0] == U256::from_be_slice(&pin.custody_point[1..33])
        && values[1] == U256::from_be_slice(&pin.custody_point[33..65]),
        "wrong custody commitment");
    ensure!(values[4] == U256::from_be_slice(&pin.application_point[1..33])
        && values[5] == U256::from_be_slice(&pin.application_point[33..65]),
        "wrong application commitment");
    ensure!(values[2] != U256::ZERO && values[2] == values[6],
        "scope bootstrap members disagree");
    ensure!(values[3] == U256::from(1), "custody key not committed");
    ensure!(values[7] == U256::from(1) + (U256::from(1) << 64),
        "wrong application key epoch or commitment");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn demo_v1_mapping_slots_match_solidity_layout() {
        // Independent `cast index bytes32 <key> 2/3` output with solc 0.8.21 layout.
        let category = B256::from_str(
            "0x2222222222222222222222222222222222222222222222222222222222222222"
        ).unwrap();
        let member = B256::from_str(
            "0x3333333333333333333333333333333333333333333333333333333333333333"
        ).unwrap();
        assert_eq!(format!("{:064x}", mapping_base(category, 2)),
            "1c54164c696bc8cabd827c3a6abed64b17697aefce3a93fdcda16d1ae4235e34");
        assert_eq!(format!("{:064x}", mapping_base(member, 3)),
            "72d7a5ee0dc635dff9aead0879cedfd39d08624c8d99e48c7895e7b26f45fbd8");
        assert_eq!(&category_policy_slots(category),
            &member_policy_slots(category, member)[..6]);
    }
}
