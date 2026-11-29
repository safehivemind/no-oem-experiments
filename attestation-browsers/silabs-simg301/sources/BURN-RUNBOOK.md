# Secure-boot burn runbook — SiMG301 EUI 20a716fffeb31dae (BRD2719A)

Everything below the line is IRREVERSIBLE (OTP). Staging artifacts are ready; nothing
here has been run. Run from `silabs-secure-vault/hw/`. SN = 440360992.

## Staged (reversible, done)
- `keys/secureboot_20a716fffeb31dae_priv.pem` — sign key (BACKED UP by AM; pub SHA-256 `1164fa39…`)
- `keys/secureboot_20a716fffeb31dae_pub.pem` — the public sign key (goes to OTP)
- `provision/user_configuration.json` — `SECURE_BOOT_ENABLE=true`, `ANTI_ROLLBACK=true`, `VERIFY_CERTIFICATE=false`
- `provision/se_manager_attestation-signed.s37` — app signed with our key (ECDSA-P256, direct signing, App Properties present, version 0x1), `verifysign` OK

## Pre-flight (reversible — confirm recovery path stays open)
```
./commander/commander security status --serialno 440360992 | grep -E 'Device erase|Debug lock'
# MUST show: Device erase = Enabled, Debug lock = Disabled  (so a bad flash auto-recovers via mass-erase)
```

---
## 🔥 IRREVERSIBLE — the burn (each prompts 'continue')
```
# 1. install the public sign key  (one-time; all future code must be signed by our key)
./commander/commander security writekey --sign keys/secureboot_20a716fffeb31dae_pub.pem --serialno 440360992

# 2. enable secure boot + tamper config  (one-time; secure boot cannot be disabled after this)
./commander/commander security writeconfig --configfile provision/user_configuration.json --serialno 440360992
```

## Post-burn (reversible)
```
# 3. flash the SIGNED app (unsigned images are now rejected)
./commander/commander flash provision/se_manager_attestation-signed.s37 --serialno 440360992

# 4. re-pull the IAT — expect -75006 to now carry an ARoT entry = SHA-256 of our app
python3 pull_tokens.py
python3 verify_token.py evidence/token-iat.hex evidence/se.pem    # look for {1:'ARoT', 2:<hash>}

# 5. propagate on-chain: build_proof auto-prefers ARoT over PRoT
cd ../../../interop-repo
python3 tools/silabs/build_proof.py --token <fresh iat> --out /tmp/arot_proof.json
#   then addAllowedCode(ARoT) on the bridge + register/verify (codeId becomes the app hash)
```

## Recovery if a flash goes wrong
Device-erase stays enabled, so Commander auto-mass-erases on a failed secure boot and you reflash
a correctly-signed image. You can ALWAYS reflash the staged signed app. The ONLY unrecoverable loss
is the sign private key itself (then no new signed images possible) — it is backed up.
