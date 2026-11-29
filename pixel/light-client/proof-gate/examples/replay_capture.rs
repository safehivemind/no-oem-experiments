//! Offline proof mathematics and DemoV1 policy against a separately selected root.
//!
//! `--capture` supplies EIP-1186 bytes. `--pins` supplies the expected root,
//! account/runtime/slot values and mode independently of the capture. This
//! program never authenticates consensus, finality, checkpoint age, or a phone.

use std::{collections::HashSet, env, fs, path::Path, str::FromStr};

use alloy::{
    primitives::{Address, B256, U256},
    rpc::types::EIP1186AccountProofResponse,
};
use eyre::{bail, ensure, Result};
use no_oem_proof_gate::{demo_v1::{self, CategoryPin, MemberPin, ScopeKeyPin}, verify_exact_slots};
use serde_json::Value;

const MAX_CAPTURE: u64 = 4 * 1024 * 1024;
const MAX_PINS: u64 = 64 * 1024;

fn read(path: &str, bound: u64) -> Result<Value> {
    let file = Path::new(path);
    ensure!(fs::metadata(file)?.len() <= bound, "selected JSON exceeds byte bound");
    let raw = fs::read(file)?;
    ensure!(raw.len() as u64 <= bound, "selected JSON exceeds byte bound");
    Ok(serde_json::from_slice(&raw)?)
}

fn value<'a>(object: &'a Value, key: &str) -> Result<&'a Value> {
    object.get(key).ok_or_else(|| eyre::eyre!("missing {key}"))
}

fn string<'a>(object: &'a Value, key: &str) -> Result<&'a str> {
    Ok(value(object, key)?.as_str().ok_or_else(|| eyre::eyre!("{key} must be string"))?)
}

fn parse<T: FromStr>(object: &Value, key: &str) -> Result<T>
where <T as FromStr>::Err: std::error::Error + Send + Sync + 'static {
    Ok(T::from_str(string(object, key)?)?)
}

fn proof(capture: &Value, key: &str) -> Result<EIP1186AccountProofResponse> {
    Ok(serde_json::from_value(value(capture, key)?.clone())?)
}

fn category(pins: &Value) -> Result<CategoryPin> {
    Ok(CategoryPin {
        id: parse(pins, "category_id")?,
        adapter: parse(pins, "adapter")?,
        adapter_code_hash: parse(pins, "adapter_code_hash")?,
        family: parse(pins, "family")?,
        policy: parse(pins, "policy")?,
        overall_eligible: value(pins, "overall_eligible")?.as_bool()
            .ok_or_else(|| eyre::eyre!("overall_eligible must be boolean"))?,
    })
}

fn point(pins: &Value, x: &str, y: &str) -> Result<[u8; 65]> {
    let x: B256 = parse(pins, x)?;
    let y: B256 = parse(pins, y)?;
    let mut out = [0_u8; 65];
    out[0] = 4;
    out[1..33].copy_from_slice(x.as_slice());
    out[33..65].copy_from_slice(y.as_slice());
    Ok(out)
}

fn replay(capture: &Value, pins: &Value) -> Result<()> {
    let root: B256 = parse(pins, "state_root")?;
    let application: Address = parse(pins, "address")?;
    let code_hash: B256 = parse(pins, "runtime_code_hash")?;
    let account = proof(capture, "proof")?;
    match string(pins, "mode")? {
        "exact_slots" => {
            let slots = value(pins, "slots")?.as_array()
                .ok_or_else(|| eyre::eyre!("slots must be array"))?;
            ensure!(slots.len() <= 64, "too many selected slots");
            let expected: Vec<(B256, U256)> = slots.iter()
                .map(|slot| Ok((parse(slot, "key")?, parse(slot, "value")?)))
                .collect::<Result<_>>()?;
            let distinct: HashSet<B256> = expected.iter().map(|(key, _)| *key).collect();
            ensure!(distinct.len() == expected.len(), "duplicate selected slot key");
            verify_exact_slots(root, &account, application, code_hash, &expected)?;
        }
        "category_policy" => {
            let adapter = proof(capture, "adapter_proof")?;
            demo_v1::verify_category_policy(root, &account, &adapter,
                application, code_hash, &category(pins)?)?;
        }
        "member_policy" => {
            let adapter = proof(capture, "adapter_proof")?;
            let member = MemberPin {
                id: parse(pins, "member_id")?, owner: parse(pins, "owner")?,
                session_key_hash: parse(pins, "session_key_hash")?,
            };
            demo_v1::verify_member_policy(root, &account, &adapter,
                application, code_hash, &category(pins)?, &member)?;
        }
        "scope_keys" => {
            let scope = ScopeKeyPin {
                scope: parse(pins, "scope")?,
                custody_point: point(pins, "custody_x", "custody_y")?,
                application_point: point(pins, "application_x", "application_y")?,
            };
            demo_v1::verify_scope_keys(root, &account, application, code_hash, &scope)?;
        }
        _ => bail!("unknown proof replay mode"),
    }
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    ensure!(args.len() == 5 && args[1] == "--capture" && args[3] == "--pins",
        "usage: replay_capture --capture CAPTURE.json --pins SELECTED_PINS.json");
    let capture = read(&args[2], MAX_CAPTURE)?;
    let pins = read(&args[4], MAX_PINS)?;
    replay(&capture, &pins)?;
    println!("PASS proof math/policy against selected state root only; consensus and finality unverified");
    Ok(())
}
