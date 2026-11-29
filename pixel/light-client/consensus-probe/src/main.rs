//! Host-only live probe for a baked-checkpoint Sepolia Helios client.
//! A host PASS does not attest to Android execution or any contract policy.

use std::{str::FromStr, time::{Duration, SystemTime, UNIX_EPOCH}};

use alloy::{eips::BlockNumberOrTag, primitives::B256};
use eyre::{ensure, Result};
use helios_ethereum::{config::networks::Network, EthereumClientBuilder};

#[tokio::main]
async fn main() -> Result<()> {
    let checkpoint = std::env::var("NO_OEM_CHECKPOINT")?;
    let consensus_rpc = std::env::var("NO_OEM_CONSENSUS_RPC")?;
    let execution_rpc = std::env::var("NO_OEM_EXECUTION_RPC")?;
    let checkpoint = B256::from_str(&checkpoint)?;

    let client = EthereumClientBuilder::new()
        .network(Network::Sepolia)
        .consensus_rpc(consensus_rpc)?
        .execution_rpc(execution_rpc)?
        .checkpoint(checkpoint)
        .strict_checkpoint_age()
        .with_config_db()
        .build()?;
    tokio::time::timeout(Duration::from_secs(90), client.wait_synced()).await??;
    ensure!(client.get_chain_id().await == 11155111, "wrong chain");
    // Sync status and the finalized block cache are published on separate
    // channels. Wait briefly for the cache, without falling back to `latest`.
    let mut block = None;
    for _ in 0..20 {
        block = client.get_block(BlockNumberOrTag::Finalized.into(), false).await?;
        if block.is_some() { break; }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let block = block.ok_or_else(|| eyre::eyre!("no verified finalized execution block"))?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    ensure!(block.header.timestamp <= now, "finalized block timestamp is in the future");
    let age = now - block.header.timestamp;
    // Probe policy only; freeze the final Sepolia age bound with the peer protocol.
    ensure!(age <= 1800, "finalized execution block is over 30 minutes old");
    println!("checkpoint={checkpoint}");
    println!("finalized_hash={}", block.header.hash);
    println!("finalized_number={}", block.header.number);
    println!("finalized_timestamp={}", block.header.timestamp);
    println!("finalized_age_seconds={age}");
    println!("finalized_state_root={}", block.header.state_root);
    client.shutdown().await;
    Ok(())
}
