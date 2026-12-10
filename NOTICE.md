# Source provenance and notices

This repository selects source from earlier TEE interop and edge-TEE
experiment work. It has fresh Git history; that does not make copied
code newly authored or remove upstream license requirements.

Retain SPDX and copyright notices in source. Some SiLabs SDK support files carry
Silicon Laboratories' original license terms.
`data/nxp/key-export/ele_crypto_hsm_pubexp.c` is NXP's MCUX SDK
`ele_crypto_hsm` example (BSD-3-Clause, NXP copyright retained) with an added
key-export probe block. blst, Helios, GrapheneOS, QuickJS,
Chicory and toolchains are separate upstream dependencies with their own terms.
A repository-wide license is intentionally not invented for this mixed import.

Public beacon fixtures contain real testnet data; they are not device captures
or proof of a completed three-participant experiment.

Collected data under `data/` preserves original signed material and required
published trust inputs. Its manifest distinguishes device captures, published
roots/reference samples, derived public keys and observations. Apple replay and
Android parsing helpers are selected from the original experiment verifiers;
NXP recovery follows the original two-capture implementation with a corrected,
limited conclusion. Captured experiment binaries are included for inspection
of their measured code pages, not execution or a source-reproducibility claim.
