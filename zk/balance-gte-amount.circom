pragma circom 2.1.6;

// ShieldLens ZK demo circuit — EDUCATIONAL ONLY.
// Proves: "I know (balance, saltB) opening balCommitment and
// (amount, saltA) opening amtCommitment, and balance >= amount"
// without revealing balance or amount.
// This is a generic Groth16 demo. It is NOT AnomaPay's ARM/resource
// machine and proves nothing about any real account or funds.

include "poseidon.circom";
include "bitify.circom";

template BalanceGteAmount(nBits) {
    // Private witness
    signal input balance;
    signal input amount;
    signal input saltBalance;
    signal input saltAmount;

    // Public outputs: Poseidon commitments only. Making them outputs
    // (not inputs) means the prover page needs no Poseidon implementation
    // of its own; the verifier sees only these two field elements.
    signal output balCommitment;
    signal output amtCommitment;

    // Commitments must open to the private values
    component balHash = Poseidon(2);
    balHash.inputs[0] <== balance;
    balHash.inputs[1] <== saltBalance;
    balCommitment <== balHash.out;

    component amtHash = Poseidon(2);
    amtHash.inputs[0] <== amount;
    amtHash.inputs[1] <== saltAmount;
    amtCommitment <== amtHash.out;

    // Range-check all values to nBits so field arithmetic cannot wrap:
    // balance, amount and (balance - amount) must each fit in nBits.
    // If balance < amount, balance - amount is a huge field element and
    // its bit decomposition fails, so no valid witness exists.
    component balBits = Num2Bits(nBits);
    balBits.in <== balance;
    component amtBits = Num2Bits(nBits);
    amtBits.in <== amount;
    component diffBits = Num2Bits(nBits);
    diffBits.in <== balance - amount;
}

component main = BalanceGteAmount(64);
