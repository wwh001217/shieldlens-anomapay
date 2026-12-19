# ZK demo artifacts — educational only

`../zk.html` proves "balance ≥ amount" with both values hidden behind
Poseidon commitments. **Generic Groth16, not AnomaPay ARM. Single-party
trusted setup, demo-only: the setup operator could forge proofs. Never
use these keys for anything real.**

## Files

| File | What |
|---|---|
| `balance-gte-amount.circom` | Circuit: private balance/amount/salts, public Poseidon commitments out, 64-bit range checks on balance, amount and balance−amount (678 non-linear constraints) |
| `balance-gte-amount.wasm` | Witness calculator (~1.8 MB, lazy-loaded by zk.html only) |
| `balance_final.zkey` | Proving key from the demo setup (~0.6 MB) |
| `verification_key.json` | Verification key |

snarkjs itself is **not vendored** (GPL-3.0; this repo is MIT). zk.html
loads pinned `snarkjs@0.8.1` from jsDelivr with an SRI hash. The main
demo page (`../index.html`) loads none of this and keeps its zero-network
property.

## Rebuild from source

Requires circom 2.2.x, snarkjs 0.8.1, circomlib 2.0.5 (GPL-3.0,
build-time only):

```bash
npm install --ignore-scripts circomlib@2.0.5 snarkjs@0.8.1
circom balance-gte-amount.circom --r1cs --wasm \
  -l node_modules/circomlib/circuits -o .
snarkjs powersoftau new bn128 11 pot11_0000.ptau
snarkjs powersoftau contribute pot11_0000.ptau pot11_0001.ptau \
  --name="demo" -e="<your entropy>"
snarkjs powersoftau prepare phase2 pot11_0001.ptau pot11_final.ptau
snarkjs groth16 setup balance-gte-amount.r1cs pot11_final.ptau balance_0000.zkey
snarkjs zkey contribute balance_0000.zkey balance_final.zkey \
  --name="demo" -e="<your entropy>"
snarkjs zkey export verificationkey balance_final.zkey verification_key.json
```

## Verify the shipped artifacts (CLI)

```bash
cat > input.json <<'EOF'
{"balance": 5000, "amount": 1800, "saltBalance": 123456789, "saltAmount": 987654321}
EOF
snarkjs groth16 fullprove input.json balance-gte-amount.wasm \
  balance_final.zkey proof.json public.json
snarkjs groth16 verify verification_key.json public.json proof.json   # OK!
# Negative: balance 100 < amount 1800 must fail witness generation.
```
