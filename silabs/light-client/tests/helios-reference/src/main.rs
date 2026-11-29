use helios_consensus_core::{*,consensus_spec::MainnetConsensusSpec as Spec,types::*};
use serde_json::{Value,json};
use std::{fs,path::PathBuf};
fn main() {
 let dir=PathBuf::from(std::env::args().nth(1).expect("data directory"));
 let read=|name:&str|->Value{serde_json::from_slice(&fs::read(dir.join(name)).unwrap()).unwrap()};
 let cfg=read("consensus-config.json");
 let boot:Bootstrap<Spec>=serde_json::from_value(read("consensus-bootstrap.json")["data"].clone()).unwrap();
 let f=|epoch,version:&str|Fork{epoch,fork_version:version.parse().unwrap()};
 let forks=Forks{genesis:f(0,"0x90000069"),altair:f(50,"0x90000070"),bellatrix:f(100,"0x90000071"),capella:f(56832,"0x90000072"),deneb:f(132608,"0x90000073"),electra:f(222464,"0x90000074"),fulu:f(272640,"0x90000075")};
 let checkpoint=format!("0x{}",cfg["checkpoint"].as_str().unwrap()).parse().unwrap();
 let genesis=format!("0x{}",cfg["genesis_root"].as_str().unwrap()).parse().unwrap();
 let now=cfg["build_slot"].as_u64().unwrap();
 verify_bootstrap::<Spec>(&boot,checkpoint,&forks).unwrap();
 let mut store=LightClientStore::<Spec>::default();apply_bootstrap(&mut store,&boot);
 let mut records=vec![json!({"stage":"bootstrap","slot":store.finalized_header.beacon().slot})];
 for value in read("sequence.json").as_array().unwrap() {
   let update:Update<Spec>=serde_json::from_value(value["data"].clone()).unwrap();
   verify_update::<Spec>(&update,now,&store,genesis,&forks).unwrap();
   let mut bad=value["data"].clone();bad["sync_aggregate"]["sync_committee_signature"]=json!(format!("0x{}","00".repeat(96)));
   let bad:Update<Spec>=serde_json::from_value(bad).unwrap();
   assert!(verify_update::<Spec>(&bad,now,&store,genesis,&forks).is_err());
   apply_update(&mut store,&update);
   records.push(json!({"stage":"committee update","slot":store.finalized_header.beacon().slot,"next_known":store.next_sync_committee.is_some()}));
 }
 let last:FinalityUpdate<Spec>=serde_json::from_value(read("consensus-finality.json")["data"].clone()).unwrap();
 verify_finality_update::<Spec>(&last,now,&store,genesis,&forks).unwrap();apply_finality_update(&mut store,&last);
 records.push(json!({"stage":"finality","header":store.finalized_header}));
 println!("{}",serde_json::to_string_pretty(&records).unwrap());
}
