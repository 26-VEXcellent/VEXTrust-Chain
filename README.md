# VEXTrust Chain

**Blockchain-based Weighted Consensus Model for VEX Claim Trust Verification**

VEXTrust Chain is a prototype trust verification system designed to evaluate the reliability of VEX (Vulnerability Exploitability eXchange) Claims in multi-issuer environments.

The system evaluates each VEX Claim using issuer role, reputation, evidence quality, and SBOM binding. When multiple issuers submit conflicting Claims for the same vulnerability, VEXTrust Chain applies a weighted consensus mechanism rather than relying only on simple majority voting.

Evidence files are stored off-chain, while their SHA-256 hashes are recorded on-chain to detect post-registration modification.

---

## Overview

VEX documents provide product-specific vulnerability status information such as `affected` or `not_affected`. However, a VEX Claim reflects the judgment of its issuer and may conflict with Claims submitted by other parties.

VEXTrust Chain addresses this issue through three core mechanisms:

* Quantitative VEX Claim trust evaluation
* Weighted consensus for conflicting Claims
* Blockchain-based Evidence integrity verification

The prototype was implemented using a Hardhat local blockchain and Solidity smart contracts.

---

## System Architecture

The system consists of the following components:

1. **Input Validation**

   * Validates VEX Claim fields
   * Checks SBOM binding
   * Verifies registered issuers

2. **Evidence Hash Verification**

   * Generates SHA-256 hashes of Evidence files
   * Stores Evidence hashes on-chain
   * Compares current Evidence hashes with registered hashes

3. **Trust Score Calculation**

   * Evaluates each Claim using issuer and Evidence-related parameters

4. **Conflict Detection**

   * Detects different VEX statuses submitted for the same vulnerability

5. **Weighted Consensus**

   * Aggregates Trust Scores by status
   * Determines the final Consensus Status
   * Calculates consensus confidence

---

## Trust Score

Each VEX Claim is evaluated using the following formula:

```text
Trust Score
= 100 × Role Weight × Reputation × Evidence Quality × SBOM Binding
```

Where:

* **Role Weight**: Weight assigned to the issuer's role
* **Reputation**: Normalized issuer reputation score
* **Evidence Quality**: Quality level of supporting Evidence
* **SBOM Binding**: Whether the Claim is correctly linked to the target SBOM component

Evidence Quality weights used in the experiment:

```text
Strong = 1.0
Normal = 0.8
Weak   = 0.5
```

---

## Issuer Configuration

The experiment uses six synthetic issuer personas:

| Issuer      | Role       | Reputation | Role Weight |
| ----------- | ---------- | ---------: | ----------: |
| VendorA     | Vendor     |         85 |         0.8 |
| VendorB     | Vendor     |         45 |         0.8 |
| ResearcherA | Researcher |         90 |         0.9 |
| ResearcherB | Researcher |         55 |         0.9 |
| CERT        | CERT       |         95 |         1.0 |
| Auditor     | Auditor    |         90 |         1.0 |

These values are synthetic parameters designed for functional validation and do not represent measured real-world institutional trust scores.

---

## Project Structure

```text
VEXTrust-Chain/
├── chain/
│   ├── contracts/
│   │   └── VEXTrustChain.sol
│   ├── scripts/
│   │   └── experiment_3_scenarios.js
│   ├── hardhat.config.js
│   ├── package.json
│   └── package-lock.json
│
├── evidence/
│   └── Evidence files used in the experiments
│
├── results/
│   └── experiment_results.json
│
├── sample-app/
│   ├── package.json
│   ├── package-lock.json
│   └── sbom.json
│
├── vex/
│   ├── issuers.json
│   └── scenario_claims.json
│
├── .gitignore
└── README.md
```

---

## Experimental Environment

* Ubuntu 24.04.2 LTS
* Node.js 20.20.2
* Hardhat 2.26.0
* Solidity 0.8.24
* cdxgen
* jq
* Hardhat Local Blockchain

The target SBOM component used in the experiment is:

```text
pkg:npm/lodash@4.17.20
```

The SBOM was generated in CycloneDX format using `cdxgen`.

---

## Installation

Clone the repository:

```bash
git clone https://github.com/26-VEXcellent/VEXTrust-Chain.git
cd VEXTrust-Chain
```

Install the Hardhat project dependencies:

```bash
cd chain
npm install
```

---

## Compile Smart Contract

```bash
npx hardhat compile
```

---

## Run Experiment

From the `chain` directory:

```bash
npx hardhat run scripts/experiment_3_scenarios.js
```

The experiment automatically:

* Deploys the `VEXTrustChain` smart contract
* Registers six issuers
* Creates and hashes Evidence files
* Submits VEX Claims on-chain
* Calculates Trust Scores
* Detects conflicting Claims
* Computes Weighted Consensus
* Performs sensitivity analysis
* Detects Evidence tampering
* Saves results to `results/experiment_results.json`

---

## Experimental Scenarios

### Scenario 1: Reliable Claim

A high-reputation Vendor submits an `affected` Claim with strong Evidence.

Purpose:

```text
Reliable Claim
→ Trust Score Calculation
→ Consensus Evaluation
→ Recommendation
```

Expected behavior:

```text
Conflict Detected: false
Tamper Detected: false
Consensus Status: affected
Recommendation: Trusted / Prioritize Patch
```

---

### Scenario 2: Conflicting Claims

Multiple issuers submit conflicting Claims for the same vulnerability.

```text
VendorA      → not_affected
VendorB      → not_affected
ResearcherA  → affected
ResearcherB  → affected
CERT         → affected
Auditor      → affected
```

The system calculates individual Trust Scores and aggregates them by status.

Experimental result:

```text
NotAffected Score : 72.40
Affected Score    : 271.75

Consensus Status  : affected
Confidence        : 78.96%
Conflict Detected : true
```

Simple majority voting produces an `affected` ratio of 66.67%, while Weighted Consensus produces 78.96%.

```text
Weighted Consensus Robustness Gap: 12.30 percentage points
```

Final recommendation:

```text
Do Not Suppress / Prioritize Review
```

---

## Sensitivity Analysis

Scenario 2 includes additional sensitivity analysis to examine whether the Consensus depends on a single parameter configuration.

```text
Case A
NotAffected × 1.0
Affected    × 1.0

Case B
NotAffected × 1.2
Affected    × 0.8

Case C
NotAffected × 1.3
Affected    × 0.7
```

Results:

| Case   | NotAffected | Affected | Consensus | Confidence |
| ------ | ----------: | -------: | --------- | ---------: |
| Case A |       72.40 |   271.75 | affected  |     78.96% |
| Case B |       86.88 |   217.40 | affected  |     71.45% |
| Case C |       94.12 |   190.22 | affected  |     66.90% |

The Consensus remained `affected` across all three configurations.

---

### Scenario 3: Tampered Evidence

Scenario 3 modifies the Evidence file previously registered in Scenario 1.

The system compares:

```text
Original On-chain Evidence Hash
            ↓
Current Evidence Hash
```

If the hashes do not match:

```text
Tamper Detected: true
Trust Score: 0
Consensus Status: invalid
Recommendation: Reject Evidence / Manual Review
```

This demonstrates that the blockchain is used as an integrity layer for Claim and Evidence history rather than as a mechanism that directly determines whether a vulnerability is truly exploitable.

---

## Experimental Results

Final validation result:

```text
S1 passed: true
S2 passed: true
S3 passed: true

Scenario Validation Result: 3/3
S2 Sensitivity Analysis Passed: true
```

The `3/3` result represents successful functional validation of the three predefined experimental scenarios. It should not be interpreted as a statistical accuracy measurement over large-scale real-world VEX datasets.

Detailed experiment results are stored in:

```text
results/experiment_results.json
```

---

## Key Contributions

VEXTrust Chain integrates:

* Quantitative VEX Claim trust evaluation
* Multi-issuer conflict detection
* Reputation- and Evidence-aware Weighted Consensus
* Protection against unsafe automatic suppression of `not_affected` Claims
* SHA-256-based Evidence tamper detection
* Blockchain-based Claim and Evidence history management

The prototype demonstrates an integrated trust verification approach for supporting vulnerability-response decisions in multi-issuer VEX environments.

---

## Limitations

This project is a functional prototype based on:

* Synthetic VEX Claims
* Synthetic issuer reputation parameters
* Hardhat local blockchain
* Three predefined validation scenarios

The experiment does not measure real-world institutional reputation or large-scale blockchain performance.

Future work may include reputation learning from historical Claim accuracy, additional VEX datasets, dynamic Evidence verification, and deployment in a multi-node blockchain environment.

---

## Team

**VEXcellent**

Sungshin Women's University
Department of Convergence Security Engineering

* Yulim Kang
* Seoyeon Kyeong
* Gaeun Park
* Taekyeong Oh

---

## Project

2026 Convergence Security Creative Software Competition

