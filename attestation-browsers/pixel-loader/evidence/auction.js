// Sealed-bid second-price auction — the ENTIRE auction logic, measured as
// sha256 of this file. Bids arrive encrypted to this workload's attested key;
// the loader decrypts them in-TCB and hands plaintext ints here. Output
// reveals ONLY the winning bidder index and the clearing (2nd) price —
// bid amounts, including the winner's own, stay sealed.
const inp = JSON.parse(readInput());
if (inp.phase === "announce") {
  print(JSON.stringify({ phase: "announce", rules: "second-price; only winner index + clearing price revealed" }));
} else {
  const bids = inp.bids;
  if (!Array.isArray(bids) || bids.length < 2) throw new Error("need >= 2 bids");
  let w = 0;
  for (let i = 1; i < bids.length; i++) if (bids[i] > bids[w]) w = i;
  let price = -1;
  for (let i = 0; i < bids.length; i++) if (i !== w && bids[i] > price) price = bids[i];
  print(JSON.stringify({ phase: "resolve", winner: w, price: price, n_bids: bids.length }));
}
