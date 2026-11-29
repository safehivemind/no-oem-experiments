//! Offline Sepolia light-client replay against an independently selected checkpoint.
//!
//! Usage: replay_consensus CAPTURE.json CHECKPOINT_ROOT OBSERVED_UNIX_SECONDS
//!        TARGET_BLOCK_NUMBER TARGET_BLOCK_HASH TARGET_STATE_ROOT
//! CAPTURE contains raw Beacon API `{version,data}` bootstrap, ordered updates,
//! and finality response. No RPC is used. The checkpoint and observation time
//! remain independent trust inputs; this is not a live-device verdict.

use std::{
    env,
    fs::File,
    io::Read,
    time::{Duration, UNIX_EPOCH},
};

use alloy::primitives::{b256, fixed_bytes, B256};
use eyre::{bail, ensure, Context, Result};
use helios_consensus_core::{
    apply_bootstrap, apply_finality_update, apply_update,
    consensus_spec::MainnetConsensusSpec,
    expected_current_slot,
    types::{Bootstrap, FinalityUpdate, Fork, Forks, LightClientHeader, LightClientStore, Update},
    verify_bootstrap, verify_finality_update, verify_update,
};
use serde::{
    de::{MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer,
};
use serde_json::Value;

const GENESIS_TIME: u64 = 1_655_733_600;
const MAX_CHECKPOINT_AGE: u64 = 1_209_600; // Helios Sepolia: 14 days.
const MAX_CAPTURE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_UPDATES: usize = 16;
const MAX_FINALITY_AGE: u64 = 1_800; // Pixel's selected finalized-state freshness window.
const GENESIS_ROOT: B256 =
    b256!("d8ea171f3c94aea21ebc42a1ed61052acf3f9209c00e4efbaaddac09ed9b8078");

fn forks() -> Forks {
    // Exact pinned Helios `ethereum/src/config/networks.rs::sepolia()` values.
    Forks {
        genesis: Fork {
            epoch: 0,
            fork_version: fixed_bytes!("90000069"),
        },
        altair: Fork {
            epoch: 50,
            fork_version: fixed_bytes!("90000070"),
        },
        bellatrix: Fork {
            epoch: 100,
            fork_version: fixed_bytes!("90000071"),
        },
        capella: Fork {
            epoch: 56832,
            fork_version: fixed_bytes!("90000072"),
        },
        deneb: Fork {
            epoch: 132608,
            fork_version: fixed_bytes!("90000073"),
        },
        electra: Fork {
            epoch: 222464,
            fork_version: fixed_bytes!("90000074"),
        },
        fulu: Fork {
            epoch: 272640,
            fork_version: fixed_bytes!("90000075"),
        },
    }
}

fn response<'a>(value: &'a Value, label: &str) -> Result<&'a Value> {
    let obj = value
        .as_object()
        .ok_or_else(|| eyre::eyre!("{label} response is not an object"))?;
    ensure!(
        obj.len() == 2
            && obj.get("version").and_then(Value::as_str).is_some()
            && obj.get("data").is_some(),
        "{label} Beacon response wrapper invalid"
    );
    ensure!(
        matches!(
            obj["version"].as_str(),
            Some("capella" | "deneb" | "electra" | "fulu")
        ),
        "{label} Beacon response version unsupported"
    );
    Ok(&obj["data"])
}

fn version_at_epoch(epoch: u64) -> Result<&'static str> {
    if epoch >= 272640 {
        Ok("fulu")
    } else if epoch >= 222464 {
        Ok("electra")
    } else if epoch >= 132608 {
        Ok("deneb")
    } else if epoch >= 56832 {
        Ok("capella")
    } else {
        bail!("captured header predates supported Sepolia Capella fork")
    }
}

fn check_version(value: &Value, header: &LightClientHeader) -> Result<()> {
    let expected = version_at_epoch(header.beacon().slot / 32)?;
    ensure!(
        value["version"] == expected,
        "Beacon wrapper version differs from Sepolia fork epoch"
    );
    // Helios verifies the decoded execution payload variant and its Merkle
    // branch against the same fork schedule. Outer header variants can share
    // a JSON shape, so their serde enum tag is not a reliable fork indicator.
    Ok(())
}

fn selected_root(value: &str, label: &str) -> Result<B256> {
    ensure!(
        value.len() == 66 && value.starts_with("0x"),
        "{label} format invalid"
    );
    let root: B256 = value.parse().wrap_err_with(|| format!("{label} invalid"))?;
    ensure!(root != B256::ZERO, "{label} zero");
    Ok(root)
}

struct UniqueValue(Value);

impl<'de> Deserialize<'de> for UniqueValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct UniqueVisitor;
        impl<'de> Visitor<'de> for UniqueVisitor {
            type Value = UniqueValue;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                write!(f, "JSON without duplicate object keys")
            }
            fn visit_bool<E: serde::de::Error>(
                self,
                v: bool,
            ) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue(Value::Bool(v)))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue(Value::from(v)))
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue(Value::from(v)))
            }
            fn visit_f64<E: serde::de::Error>(self, v: f64) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue(Value::from(v)))
            }
            fn visit_str<E: serde::de::Error>(
                self,
                v: &str,
            ) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue(Value::from(v)))
            }
            fn visit_string<E: serde::de::Error>(
                self,
                v: String,
            ) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue(Value::from(v)))
            }
            fn visit_none<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue(Value::Null))
            }
            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(v) = seq.next_element::<UniqueValue>()? {
                    out.push(v.0);
                }
                Ok(UniqueValue(Value::Array(out)))
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut out = serde_json::Map::new();
                while let Some((key, value)) = map.next_entry::<String, UniqueValue>()? {
                    if out.insert(key, value.0).is_some() {
                        return Err(serde::de::Error::custom("duplicate JSON key"));
                    }
                }
                Ok(UniqueValue(Value::Object(out)))
            }
        }
        deserializer.deserialize_any(UniqueVisitor)
    }
}

fn slot_time(slot: u64) -> Result<u64> {
    GENESIS_TIME
        .checked_add(
            slot.checked_mul(12)
                .ok_or_else(|| eyre::eyre!("slot overflow"))?,
        )
        .ok_or_else(|| eyre::eyre!("slot time overflow"))
}

fn verify_capture(
    capture: &Value,
    checkpoint: B256,
    observed: u64,
    target_number: u64,
    target_hash: B256,
    target_state_root: B256,
) -> Result<()> {
    let capture = capture
        .as_object()
        .ok_or_else(|| eyre::eyre!("capture must be object"))?;
    ensure!(
        capture.len() == 3
            && capture.contains_key("bootstrap")
            && capture.contains_key("updates")
            && capture.contains_key("finality"),
        "capture fields differ"
    );
    ensure!(
        observed >= GENESIS_TIME,
        "observation predates Sepolia genesis"
    );
    let observed_time = UNIX_EPOCH
        .checked_add(Duration::from_secs(observed))
        .ok_or_else(|| eyre::eyre!("observation time overflow"))?;
    let current_slot = expected_current_slot(observed_time, GENESIS_TIME);
    let bootstrap: Bootstrap<MainnetConsensusSpec> =
        serde_json::from_value(response(&capture["bootstrap"], "bootstrap")?.clone())?;
    check_version(&capture["bootstrap"], bootstrap.header())?;
    let bootstrap_slot = bootstrap.header().beacon().slot;
    let bootstrap_time = slot_time(bootstrap_slot)?;
    ensure!(
        bootstrap_time <= observed && observed - bootstrap_time <= MAX_CHECKPOINT_AGE,
        "selected checkpoint exceeds Sepolia age bound or is in future"
    );
    verify_bootstrap(&bootstrap, checkpoint, &forks())
        .wrap_err("Helios bootstrap verification failed")?;
    let mut store = LightClientStore::<MainnetConsensusSpec>::default();
    apply_bootstrap(&mut store, &bootstrap);
    let updates = capture["updates"]
        .as_array()
        .ok_or_else(|| eyre::eyre!("updates must be array"))?;
    ensure!(updates.len() <= MAX_UPDATES, "too many captured updates");
    for (index, value) in updates.iter().enumerate() {
        let update: Update<MainnetConsensusSpec> =
            serde_json::from_value(response(value, "update")?.clone())
                .wrap_err_with(|| format!("update {index} malformed"))?;
        check_version(value, update.attested_header())?;
        verify_update(&update, current_slot, &store, GENESIS_ROOT, &forks())
            .wrap_err_with(|| format!("Helios update {index} verification failed"))?;
        apply_update(&mut store, &update);
    }
    let finality: FinalityUpdate<MainnetConsensusSpec> =
        serde_json::from_value(response(&capture["finality"], "finality")?.clone())?;
    check_version(&capture["finality"], finality.attested_header())?;
    verify_finality_update(&finality, current_slot, &store, GENESIS_ROOT, &forks())
        .wrap_err("Helios finality verification failed")?;
    apply_finality_update(&mut store, &finality);
    let final_header = &store.finalized_header;
    let final_slot = final_header.beacon().slot;
    ensure!(
        final_slot > bootstrap_slot,
        "finality did not advance beyond checkpoint"
    );
    let final_time = slot_time(final_slot)?;
    ensure!(
        final_time <= observed && observed - final_time <= MAX_FINALITY_AGE,
        "finalized target exceeds Pixel freshness window or is in future"
    );
    let execution = final_header
        .execution()
        .map_err(|_| eyre::eyre!("finalized execution header missing"))?;
    ensure!(
        *execution.timestamp() == final_time,
        "finalized execution timestamp differs from Sepolia slot time"
    );
    ensure!(
        *execution.block_number() == target_number
            && *execution.block_hash() == target_hash
            && *execution.state_root() == target_state_root,
        "authenticated finalized execution header differs from selected target"
    );
    Ok(())
}

fn run() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    ensure!(args.len() == 7, "usage: replay_consensus CAPTURE.json CHECKPOINT_ROOT OBSERVED_UNIX_SECONDS TARGET_BLOCK_NUMBER TARGET_BLOCK_HASH TARGET_STATE_ROOT");
    let mut raw = Vec::new();
    File::open(&args[1])?
        .take(MAX_CAPTURE_BYTES + 1)
        .read_to_end(&mut raw)?;
    ensure!(
        raw.len() as u64 <= MAX_CAPTURE_BYTES,
        "capture exceeds size bound"
    );
    let capture: Value = serde_json::from_slice::<UniqueValue>(&raw)?.0;
    let checkpoint = selected_root(&args[2], "checkpoint root")?;
    let observed: u64 = args[3].parse().wrap_err("observation time invalid")?;
    let target_number: u64 = args[4].parse().wrap_err("target block number invalid")?;
    let target_hash = selected_root(&args[5], "target block hash")?;
    let target_state_root = selected_root(&args[6], "target state root")?;
    verify_capture(
        &capture,
        checkpoint,
        observed,
        target_number,
        target_hash,
        target_state_root,
    )?;
    println!("PASS Helios Sepolia finalized execution block {target_number} hash {target_hash} state root {target_state_root}; caller-supplied checkpoint and observation time remain trust inputs; no live-device claim");
    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("FAIL {err:#}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::{verify_capture, version_at_epoch, UniqueValue};
    use alloy::primitives::{b256, B256};
    use serde_json::Value;

    const CHECKPOINT: B256 =
        b256!("0da4347ed32be19f24bfda8515fca56df08218b2da679a7a7e2b630fca70b80c");
    const TARGET_HASH: B256 =
        b256!("450fc77b1181db91a13ac11cacc33f6e01bcc1c37f4bd7b0b57f603df45c1da5");
    const TARGET_STATE: B256 =
        b256!("2b1e378adf4e23e6733df9baa0724180bb660392d3eb8b96f8ba6f7dbf28dc5c");
    const OBSERVED: u64 = 1_790_205_529;
    const TARGET_NUMBER: u64 = 11_768_012;

    fn fixture() -> Value {
        serde_json::from_str(include_str!("../testdata/sepolia_consensus_20260923.json")).unwrap()
    }

    fn replay(value: &Value) -> eyre::Result<()> {
        verify_capture(
            value,
            CHECKPOINT,
            OBSERVED,
            TARGET_NUMBER,
            TARGET_HASH,
            TARGET_STATE,
        )
    }

    #[test]
    fn actual_sepolia_fulu_bootstrap_and_finality() {
        replay(&fixture()).unwrap();
    }

    #[test]
    fn wrong_checkpoint_and_target_pins_fail() {
        let value = fixture();
        assert!(verify_capture(
            &value,
            B256::repeat_byte(0x11),
            OBSERVED,
            TARGET_NUMBER,
            TARGET_HASH,
            TARGET_STATE
        )
        .is_err());
        assert!(verify_capture(
            &value,
            CHECKPOINT,
            OBSERVED,
            TARGET_NUMBER + 1,
            TARGET_HASH,
            TARGET_STATE
        )
        .is_err());
        assert!(verify_capture(
            &value,
            CHECKPOINT,
            OBSERVED,
            TARGET_NUMBER,
            B256::repeat_byte(0x22),
            TARGET_STATE
        )
        .is_err());
        assert!(verify_capture(
            &value,
            CHECKPOINT,
            OBSERVED,
            TARGET_NUMBER,
            TARGET_HASH,
            B256::repeat_byte(0x33)
        )
        .is_err());
    }

    #[test]
    fn altered_finality_signature_and_branch_fail() {
        let mut value = fixture();
        value["finality"]["data"]["sync_aggregate"]["sync_committee_signature"] =
            Value::String(format!("0x{}", "00".repeat(96)));
        assert!(replay(&value).is_err());
        let mut value = fixture();
        value["finality"]["data"]["finality_branch"][0] =
            Value::String(format!("0x{}", "11".repeat(32)));
        assert!(replay(&value).is_err());
    }

    #[test]
    fn stale_future_and_wrong_wrapper_fail() {
        let value = fixture();
        assert!(verify_capture(
            &value,
            CHECKPOINT,
            OBSERVED + 1_000,
            TARGET_NUMBER,
            TARGET_HASH,
            TARGET_STATE
        )
        .is_err());
        assert!(verify_capture(
            &value,
            CHECKPOINT,
            OBSERVED - 300,
            TARGET_NUMBER,
            TARGET_HASH,
            TARGET_STATE
        )
        .is_err());
        let mut value = fixture();
        value["finality"]["version"] = Value::String("electra".into());
        assert!(replay(&value).is_err());
    }

    #[test]
    fn duplicate_json_keys_fail() {
        assert!(serde_json::from_slice::<UniqueValue>(br#"{"x":1,"x":2}"#).is_err());
        assert!(serde_json::from_slice::<UniqueValue>(br#"{"x":{"y":1,"y":2}}"#).is_err());
    }

    #[test]
    fn sepolia_wrapper_epoch_boundaries() {
        assert!(version_at_epoch(56831).is_err());
        assert_eq!(version_at_epoch(56832).unwrap(), "capella");
        assert_eq!(version_at_epoch(132607).unwrap(), "capella");
        assert_eq!(version_at_epoch(132608).unwrap(), "deneb");
        assert_eq!(version_at_epoch(222463).unwrap(), "deneb");
        assert_eq!(version_at_epoch(222464).unwrap(), "electra");
        assert_eq!(version_at_epoch(272639).unwrap(), "electra");
        assert_eq!(version_at_epoch(272640).unwrap(), "fulu");
    }
}
