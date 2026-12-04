# Kaigi public statements for Makoto

The Kamotsu module `kaigi_statement` constructs the public instance columns used by the Rust `kaigi_zk` authorization and usage relations. Authorization validates all four identity limbs, the role and the participation sequence, and returns 25 canonical Pasta Fp words. Usage validates the positive duration and returns 21 words. The APIs preserve little-endian 64-bit identity and digest limbs and reject noncanonical output scalars. Each output is a contiguous array of 32-byte words suitable for the stock PLONK verifier.

Call `authorization(context, outputs)` for host creation, joining, leaving or host termination. Call `usage(context, outputs)` for a host-bound usage record. The caller supplies authenticated context and compares the resulting statement with the proof's public column. The separate `iroha_plonk` package owns the verification equation. Witness handling and proof production remain in the Rust Kaigi implementation.

The differential conformance harness uses Rust's actual public context validators and `instance()` methods. It compares every output byte for boundary, role, field and high-limb cases. The optional two original proof columns also check their exact encoded public rows. Supply matching Cargo-built Kaigi and ff artifacts and a checked Kamotsu toolchain.

```sh
python3 conformance/compare.py --kamotsu "$KAMOTSU" \
  --kaigi-rlib "$KAIGI_RLIB" --ff-rlib "$FF_RLIB" --stock "$PUBLIC_STOCK"
```

Licensed under Apache-2.0.
