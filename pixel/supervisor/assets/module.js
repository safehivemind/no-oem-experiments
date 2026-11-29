// Supervisor policy module.
//
// A pure function: every fact is computed by the bootstrapper before this runs, and
// the only output is one verdict. It cannot ask a question mid-execution, cannot reach
// the key, and cannot see anything the bootstrapper did not put in `facts`.
//
// This file is what the group actually governs. Its sha256 is the module id the signed
// snapshot authorises, so changing policy means publishing a new hash — no reflash.

var facts = JSON.parse(readInput());

function decide(f) {
  if (f.domain !== "edgetee-supervisor-v2")
    return { allow: false, reason: "wrong_domain" };

  // The bootstrapper resolved this against the authorised allowlist. The module is not
  // trusted to re-derive it; it decides what to do about it.
  if (f.chain.allowed_app_hash !== true)
    return { allow: false, reason: "not_allowlisted" };

  // Policy the group can change without touching the image: refuse to sign for a caller
  // whose package is not one the secretary is supposed to serve.
  var permitted = ["com.edgetee.workload", "com.edgetee.secretary"];
  if (permitted.indexOf(f.caller_package) < 0)
    return { allow: false, reason: "package_not_permitted" };

  return { allow: true, reason: "in_allowlist" };
}

print(JSON.stringify(decide(facts)));
