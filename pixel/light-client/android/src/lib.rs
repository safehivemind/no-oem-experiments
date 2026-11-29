//! Android JNI surface for Sepolia consensus finality.
//!
//! It reports finalized block metadata and exact AppRegistry and DemoV1 proofs.
//! The deployed DemoV1 is paused, so this bridge has no application signing
//! authority yet.

use std::{str::FromStr, time::{Duration, SystemTime, UNIX_EPOCH}};

use alloy::{
    eips::{BlockId, BlockNumberOrTag},
    primitives::{keccak256, Address, B256, U256},
};
use eyre::{ensure, Result};
use helios_ethereum::{config::networks::Network, EthereumClientBuilder};
use jni::{objects::{JClass, JObject, JString}, EnvUnowned};
use serde_json::json;
use no_oem_proof_gate::demo_v1::{self, CategoryPin, MemberPin, ScopeKeyPin};

// Build-time input. This root is part of the measured APK/OTA bytes. Never
// accept a runtime fallback, Intent extra, file, or RPC-reported replacement.
const CHECKPOINT: &str = env!("NO_OEM_CHECKPOINT");
// Transport is untrusted; Helios validates bootstrap and finality from the
// baked checkpoint. A local relay allows a measured APK to work over USB.
const CONSENSUS_RPC: &str = env!("NO_OEM_CONSENSUS_RPC");
// Untrusted transport for proof bytes. A build may point this at a local relay;
// proof content is still checked against the consensus-verified state root.
const EXECUTION_RPC: &str = env!("NO_OEM_EXECUTION_RPC");
const MAX_FINALIZED_AGE_SECONDS: u64 = 1800;
const APP_REGISTRY: &str = "0xe16d3ae695D23E4B06C76B075a70dF6d0aAa2F39";
const APP_REGISTRY_CODE_HASH: &str =
    "0x17f28457a93369f335138ffbf1e3ef4bccc06dfcb768c264522fd31666450e30";
const APP_REGISTRY_OWNER: &str = "0x97883cb4b2f21530277f86490d8881654e36e6aa";
const APPLICATION: &str = "0x6aA1136a52EC5f556834e35Bf8B558a53a0581a4";
const APPLICATION_CODE_HASH: &str =
    "0xb0deacb6625f229f1a1ec6fc8205fcb670459c2069b18c21c37ea5a20d3ff5c2";
// Selected dstack V3 is live. Pixel V4 is a candidate until the new measured
// image and its immutable admission adapter are registered on Sepolia.
const DSTACK_CATEGORY: &str = "0x05cc86f61a146fa97d00b1bd881b8577de6ea079a6e8d9709afa7f4079319c69";
const PIXEL_CATEGORY: &str = "0xac1caae3735b72f907f96a398ff72e8da701feba4e1a948ee812a2d9d1f94d8d";
const SILABS_CATEGORY: &str = "0x882c0c9ef17a6cfbbc7feaa449da7f92d32d13e64875614de503a9af5febfb89";
const DSTACK_FAMILY: &str = "0xa9372b482a593d12e2e8f2b5b78641238e2a0f64f863a0b9273e843e8b59cad6";
const PIXEL_FAMILY: &str = "0x4e3a291050157be3b37a3cdd1a0e0257955a39db200c140132df1f8abd9be69b";
const SILABS_FAMILY: &str = "0xfbad068e06e4c5be7096a10bde1b56673f8036148c4217d8cce96769dde10128";
const DSTACK_POLICY: &str = "0x355479e59b847dd52b6118b3ceba3655496311c5e6b8548d9feb1e93cc2ae75c";
const PIXEL_POLICY: &str = "0x1f7292372c51bfb41dcf4dc58af4ca976857366f18b903370cc494927bd92a50";
const SILABS_POLICY: &str = "0x56ca66d362afd9a32790a63b3f45b79785154ebd16200075a5051af289ceaa8c";

fn category_policy(id: B256) -> Result<(B256, B256)> {
    for (category, family, policy) in [
        (DSTACK_CATEGORY, DSTACK_FAMILY, DSTACK_POLICY),
        (PIXEL_CATEGORY, PIXEL_FAMILY, PIXEL_POLICY),
        (SILABS_CATEGORY, SILABS_FAMILY, SILABS_POLICY),
    ] {
        if id == B256::from_str(category)? {
            return Ok((B256::from_str(family)?, B256::from_str(policy)?));
        }
    }
    eyre::bail!("category outside published No-OEM policy")
}

#[cfg(test)]
mod pin_tests {
    use super::*;

    #[test]
    fn selected_dstack_v3_category_only() {
        let new_category = B256::from_str(DSTACK_CATEGORY).unwrap();
        let retired_v2 = B256::from_str(
            "0x81b607d58232295ac16895bd3c93e0bc26e6078de06856e35693be7cc26f2640",
        ).unwrap();
        assert_eq!(category_policy(new_category).unwrap(),
            (B256::from_str(DSTACK_FAMILY).unwrap(),
             B256::from_str(DSTACK_POLICY).unwrap()));
        assert!(category_policy(retired_v2).is_err());
    }

    #[test]
    fn candidate_pixel_v4_category_only() {
        let new_category = B256::from_str(PIXEL_CATEGORY).unwrap();
        let retired_v3 = B256::from_str(
            "0xffbf0b87df11911fb0067998be89375b0959ac60c0d6bd2521cd8593ec451eda",
        ).unwrap();
        assert_eq!(category_policy(new_category).unwrap(),
            (B256::from_str(PIXEL_FAMILY).unwrap(),
             B256::from_str(PIXEL_POLICY).unwrap()));
        assert!(category_policy(retired_v3).is_err());
    }
}

fn scope_point(x: B256, y: B256) -> [u8; 65] {
    let mut point = [0u8; 65];
    point[0] = 4;
    point[1..33].copy_from_slice(x.as_slice());
    point[33..65].copy_from_slice(y.as_slice());
    point
}

fn query(app_hash: Option<B256>, peers: Vec<(B256, B256)>,
         scope_keys: Option<(B256, B256, B256, B256, B256)>,
         pixel_category: bool) -> Result<serde_json::Value> {
    ensure!(peers.len() <= 2 && (peers.len() < 2 || peers[0] != peers[1]),
        "wrong peer proof request");
    let checkpoint = B256::from_str(CHECKPOINT)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let client = EthereumClientBuilder::new()
            .network(Network::Sepolia)
            .consensus_rpc(CONSENSUS_RPC)?
            .execution_rpc(EXECUTION_RPC)?
            .checkpoint(checkpoint)
            .strict_checkpoint_age()
            .with_config_db()
            .build()?;
        tokio::time::timeout(Duration::from_secs(90), client.wait_synced()).await??;
        ensure!(client.get_chain_id().await == 11155111, "wrong chain");
        let mut block = None;
        for _ in 0..20 {
            block = client.get_block(BlockNumberOrTag::Finalized.into(), false).await?;
            if block.is_some() { break; }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let block = block.ok_or_else(|| eyre::eyre!("no verified finalized block"))?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        ensure!(block.header.timestamp <= now, "finalized timestamp is in the future");
        let age = now - block.header.timestamp;
        ensure!(age <= MAX_FINALIZED_AGE_SECONDS, "finalized block is too old");
        let mut result = json!({
            "ok": true,
            "authority": "helios_verified_finality_only",
            "chain_id": 11155111,
            "checkpoint": CHECKPOINT,
            "block_number": block.header.number,
            "block_hash": block.header.hash.to_string(),
            "block_timestamp": block.header.timestamp,
            "block_age_seconds": age,
            "state_root": block.header.state_root.to_string(),
            "policy_verified": false,
            "app_registry_proof_verified": false,
            "application_account_proof_verified": false,
            "peer_policy_verified": false,
            "transport": {
                "consensus_rpc": CONSENSUS_RPC,
                "execution_rpc": EXECUTION_RPC,
            }
        });
        if let Some(app_hash) = app_hash {
            // DemoV1 is the sole fresh membership authority. A verified
            // AppRegistry workload slot must never stand in for this proof.
            let application = Address::from_str(APPLICATION)?;
            let application_hash = B256::from_str(APPLICATION_CODE_HASH)?;
            let paused_slot = B256::from(U256::from(1).to_be_bytes());
            let application_proof = client
                .get_proof(application, &[paused_slot], BlockId::Hash(block.header.hash.into()))
                .await?;
            let paused_proofs: Vec<_> = application_proof.storage_proof.iter()
                .filter(|p| p.key.as_b256() == paused_slot)
                .collect();
            ensure!(paused_proofs.len() == 1, "missing or duplicate DemoV1 pause slot");
            let paused_value = paused_proofs[0].value;
            no_oem_proof_gate::verify_exact_slots(
                block.header.state_root,
                &application_proof,
                application,
                application_hash,
                &[(paused_slot, paused_value)],
            )?;
            ensure!(paused_value == U256::ZERO || paused_value == U256::from(1),
                "invalid DemoV1 pause slot");
            result["application"] = json!({
                "address": APPLICATION,
                "runtime_code_hash": APPLICATION_CODE_HASH,
                "application_epoch": 1,
                "paused": paused_value == U256::from(1),
                "proof": application_proof,
            });
            result["application_account_proof_verified"] = json!(true);
            let address = Address::from_str(APP_REGISTRY)?;
            let expected_code_hash = B256::from_str(APP_REGISTRY_CODE_HASH)?;
            let mut preimage = [0u8; 64];
            preimage[..32].copy_from_slice(app_hash.as_slice());
            let allowed_slot = keccak256(preimage);
            let module_slot = B256::from(U256::from(1).to_be_bytes());
            let packed_slot = B256::from(U256::from(2).to_be_bytes());
            let slots = [allowed_slot, module_slot, packed_slot];
            let proof = client
                .get_proof(address, &slots, BlockId::Hash(block.header.hash.into()))
                .await?;
            let value = |key: B256| -> Result<U256> {
                let matches: Vec<_> = proof.storage_proof.iter()
                    .filter(|p| p.key.as_b256() == key)
                    .collect();
                ensure!(matches.len() == 1, "missing or duplicate policy slot");
                Ok(matches[0].value)
            };
            let allowed = value(allowed_slot)?;
            let module = value(module_slot)?;
            let packed = value(packed_slot)?;
            no_oem_proof_gate::verify_exact_slots(
                block.header.state_root,
                &proof,
                address,
                expected_code_hash,
                &[(allowed_slot, allowed), (module_slot, module), (packed_slot, packed)],
            )?;
            ensure!(allowed == U256::ZERO || allowed == U256::from(1), "invalid allowlist boolean");
            let epoch = packed & U256::from(u64::MAX);
            let owner = (packed >> 64) & ((U256::from(1) << 160) - U256::from(1));
            let expected_owner = U256::from_str(APP_REGISTRY_OWNER)?;
            ensure!(owner == expected_owner, "wrong AppRegistry owner");
            result["app_registry"] = json!({
                "address": APP_REGISTRY,
                "runtime_code_hash": APP_REGISTRY_CODE_HASH,
                "app_hash": app_hash.to_string(),
                "allowed": allowed == U256::from(1),
                "module_id": format!("0x{module:064x}"),
                "epoch": epoch.to::<u64>(),
                "owner": APP_REGISTRY_OWNER,
                "proof": proof,
            });
            result["app_registry_proof_verified"] = json!(true);
        }
        let mut peer_results = Vec::with_capacity(peers.len());
        for (member_id, category_id) in peers {
            let (family, policy) = category_policy(category_id)?;
            let application = Address::from_str(APPLICATION)?;
            let application_hash = B256::from_str(APPLICATION_CODE_HASH)?;
            let slots = demo_v1::member_policy_slots(category_id, member_id);
            let proof = client.get_proof(application, &slots,
                BlockId::Hash(block.header.hash.into())).await?;
            // Values here select the adapter account to fetch. They gain no
            // authority until the complete proof set is checked below.
            let adapter_word = demo_v1::exact_value(&proof, slots[1])?;
            let code_hash_word = demo_v1::exact_value(&proof, slots[2])?;
            let flags = demo_v1::exact_value(&proof, slots[5])?;
            let owner_word = demo_v1::exact_value(&proof, slots[6])?;
            let key_hash_word = demo_v1::exact_value(&proof, slots[9])?;
            let adapter_bytes = adapter_word.to_be_bytes::<32>();
            let owner_bytes = owner_word.to_be_bytes::<32>();
            let adapter = Address::from_slice(&adapter_bytes[12..]);
            let owner = Address::from_slice(&owner_bytes[12..]);
            let adapter_code_hash = B256::from(code_hash_word.to_be_bytes());
            let key_hash = B256::from(key_hash_word.to_be_bytes());
            let adapter_proof = client.get_proof(adapter, &[],
                BlockId::Hash(block.header.hash.into())).await?;
            let category = CategoryPin {
                id: category_id, adapter, adapter_code_hash,
                family, policy,
                overall_eligible: (flags & U256::from(1)) == U256::from(1),
            };
            let member = MemberPin { id: member_id, owner, session_key_hash: key_hash };
            demo_v1::verify_member_policy(block.header.state_root, &proof,
                &adapter_proof, application, application_hash, &category, &member)?;
            peer_results.push(json!({
                "member_id": member_id,
                "category_id": category_id,
                "family": family,
                "policy": policy,
                "adapter": adapter,
                "adapter_code_hash": adapter_code_hash,
                "owner": owner,
                "session_key_hash": key_hash,
                "overall_eligible": category.overall_eligible,
                "application_proof": proof,
                "adapter_proof": adapter_proof,
            }));
            result["application_account_proof_verified"] = json!(true);
        }
        if peer_results.len() == 1 {
            result["peer"] = peer_results.remove(0);
            result["peer_policy_verified"] = json!(true);
        } else if peer_results.len() == 2 {
            result["peers"] = json!(peer_results);
            result["peer_pair_policy_verified"] = json!(true);
        }
        if pixel_category {
            let category_id = B256::from_str(PIXEL_CATEGORY)?;
            let application = Address::from_str(APPLICATION)?;
            let application_hash = B256::from_str(APPLICATION_CODE_HASH)?;
            let slots = demo_v1::category_policy_slots(category_id);
            let proof = client.get_proof(application, &slots,
                BlockId::Hash(block.header.hash.into())).await?;
            let adapter_word = demo_v1::exact_value(&proof, slots[1])?;
            let code_hash_word = demo_v1::exact_value(&proof, slots[2])?;
            let flags = demo_v1::exact_value(&proof, slots[5])?;
            let adapter_bytes = adapter_word.to_be_bytes::<32>();
            let adapter = Address::from_slice(&adapter_bytes[12..]);
            let adapter_code_hash = B256::from(code_hash_word.to_be_bytes());
            let adapter_proof = client.get_proof(adapter, &[],
                BlockId::Hash(block.header.hash.into())).await?;
            let category = CategoryPin {
                id: category_id, adapter, adapter_code_hash,
                family: B256::from_str(PIXEL_FAMILY)?,
                policy: B256::from_str(PIXEL_POLICY)?,
                overall_eligible: (flags & U256::from(1)) == U256::from(1),
            };
            demo_v1::verify_category_policy(block.header.state_root,
                &proof, &adapter_proof, application, application_hash, &category)?;
            result["pixel_category"] = json!({
                "category_id": category_id,
                "adapter": adapter,
                "adapter_code_hash": adapter_code_hash,
                "family": category.family,
                "policy": category.policy,
                "overall_eligible": category.overall_eligible,
                "application_proof": proof,
                "adapter_proof": adapter_proof,
            });
            result["application_account_proof_verified"] = json!(true);
            result["pixel_category_verified"] = json!(true);
        }
        if let Some((scope, custody_x, custody_y, app_x, app_y)) = scope_keys {
            ensure!(scope == B256::ZERO || category_policy(scope).is_ok(),
                "scope outside No-OEM policy");
            let application = Address::from_str(APPLICATION)?;
            let application_hash = B256::from_str(APPLICATION_CODE_HASH)?;
            let slots = demo_v1::scope_key_slots(scope);
            let proof = client.get_proof(application, &slots,
                BlockId::Hash(block.header.hash.into())).await?;
            let pin = ScopeKeyPin {
                scope,
                custody_point: scope_point(custody_x, custody_y),
                application_point: scope_point(app_x, app_y),
            };
            demo_v1::verify_scope_keys(block.header.state_root, &proof,
                application, application_hash, &pin)?;
            result["scope_keys"] = json!({
                "scope": scope,
                "custody_x": custody_x,
                "custody_y": custody_y,
                "application_x": app_x,
                "application_y": app_y,
                "proof": proof,
            });
            result["application_account_proof_verified"] = json!(true);
            result["scope_keys_verified"] = json!(true);
        }
        client.shutdown().await;
        Ok(result)
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_edgetee_supervisor_LightClientBridge_initialize<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    context: JObject<'caller>,
) -> JString<'caller> {
    unowned_env.with_env(|env| {
        let status = match rustls_platform_verifier::android::init_with_env(env, context) {
            Ok(()) => "ok".to_string(),
            Err(error) => format!("Android TLS initialization failed: {error}"),
        };
        JString::from_str(env, status)
    }).resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_edgetee_supervisor_LightClientBridge_finalizedJson<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
) -> JString<'caller> {
    unowned_env.with_env(|env| {
        let result = match query(None, Vec::new(), None, false) {
            Ok(value) => value,
            Err(error) => json!({"ok": false, "error": format!("{error:?}")}),
        };
        JString::from_str(env, result.to_string())
    }).resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_edgetee_supervisor_LightClientBridge_policyJson<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    app_hash: JString<'caller>,
) -> JString<'caller> {
    unowned_env.with_env(|env| {
        let result = (|| -> Result<_> {
            let hash = B256::from_str(&app_hash.to_string())?;
            query(Some(hash), Vec::new(), None, false)
        })();
        let result = match result {
            Ok(value) => value,
            Err(error) => json!({"ok": false, "error": format!("{error:?}")}),
        };
        JString::from_str(env, result.to_string())
    }).resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_edgetee_supervisor_LightClientBridge_peerPolicyJson<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    member_id: JString<'caller>,
    category_id: JString<'caller>,
) -> JString<'caller> {
    unowned_env.with_env(|env| {
        let result = (|| -> Result<_> {
            let member = B256::from_str(&member_id.to_string())?;
            let category = B256::from_str(&category_id.to_string())?;
            query(None, vec![(member, category)], None, false)
        })();
        let result = match result {
            Ok(value) => value,
            Err(error) => json!({"ok": false, "error": format!("{error:?}")}),
        };
        JString::from_str(env, result.to_string())
    }).resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_edgetee_supervisor_LightClientBridge_peerPairPolicyJson<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    sender_member: JString<'caller>, sender_category: JString<'caller>,
    recipient_member: JString<'caller>, recipient_category: JString<'caller>,
) -> JString<'caller> {
    unowned_env.with_env(|env| {
        let result = (|| -> Result<_> {
            query(None, vec![
                (B256::from_str(&sender_member.to_string())?,
                 B256::from_str(&sender_category.to_string())?),
                (B256::from_str(&recipient_member.to_string())?,
                 B256::from_str(&recipient_category.to_string())?),
            ], None, false)
        })();
        let result = match result {
            Ok(value) => value,
            Err(error) => json!({"ok": false, "error": format!("{error:?}")}),
        };
        JString::from_str(env, result.to_string())
    }).resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_edgetee_supervisor_LightClientBridge_scopeKeysJson<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    scope: JString<'caller>,
    custody_x: JString<'caller>, custody_y: JString<'caller>,
    app_x: JString<'caller>, app_y: JString<'caller>,
) -> JString<'caller> {
    unowned_env.with_env(|env| {
        let result = (|| -> Result<_> {
            query(None, Vec::new(), Some((
                B256::from_str(&scope.to_string())?,
                B256::from_str(&custody_x.to_string())?,
                B256::from_str(&custody_y.to_string())?,
                B256::from_str(&app_x.to_string())?,
                B256::from_str(&app_y.to_string())?,
            )), false)
        })();
        let result = match result {
            Ok(value) => value,
            Err(error) => json!({"ok": false, "error": format!("{error:?}")}),
        };
        JString::from_str(env, result.to_string())
    }).resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_edgetee_supervisor_LightClientBridge_pixelCategoryJson<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
) -> JString<'caller> {
    unowned_env.with_env(|env| {
        let result = match query(None, Vec::new(), None, true) {
            Ok(value) => value,
            Err(error) => json!({"ok": false, "error": format!("{error:?}")}),
        };
        JString::from_str(env, result.to_string())
    }).resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}
