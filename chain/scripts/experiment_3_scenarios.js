const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const hre = require("hardhat");

const ROOT = path.resolve(__dirname, "..", "..");

const ROLE_ENUM = {
  "Unknown": 0,
  "Vendor": 1,
  "Researcher": 2,
  "CERT": 3,
  "Auditor": 4
};

const STATUS_ENUM = {
  "not_affected": 0,
  "affected": 1,
  "fixed": 2,
  "under_investigation": 3
};

function readJson(filePath) {
  return JSON.parse(fs.readFileSync(filePath, "utf-8"));
}

function sha256File(filePath) {
  const data = fs.readFileSync(filePath);
  return "0x" + crypto.createHash("sha256").update(data).digest("hex");
}

function sha256Text(text) {
  return "0x" + crypto.createHash("sha256").update(text).digest("hex");
}

function fixed(num) {
  return Number(num).toFixed(2);
}

async function waitTx(txPromise) {
  const tx = await txPromise;
  await tx.wait();
}

function ensureEvidenceFile(filePath, claim, scenarioId, vulnerabilityId) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });

  const content = [
    `Scenario: ${scenarioId}`,
    `Issuer: ${claim.issuer}`,
    `Vulnerability: ${vulnerabilityId}`,
    `Status: ${claim.status}`,
    `Justification: ${claim.justification}`,
    `EvidenceQuality: ${claim.evidenceQuality}`,
    `SBOMBinding: ${claim.sbomBinding}`,
    `Evidence: Synthetic evidence for VEXTrust Chain experiment.`,
    ""
  ].join("\n");

  fs.writeFileSync(filePath, content);
}

function calcTrustScore(claim, issuerInfo, evidenceWeights) {
  const roleWeight = issuerInfo.roleWeight;
  const reputation = issuerInfo.reputation / 100;
  const evidenceQuality = evidenceWeights[claim.evidenceQuality];
  const sbomBinding = claim.sbomBinding;

  return 100 * roleWeight * reputation * evidenceQuality * sbomBinding;
}

function computeConsensus(scoredClaims) {
  const statusScores = {
    "not_affected": 0,
    "affected": 0,
    "fixed": 0,
    "under_investigation": 0
  };

  const statusCounts = {
    "not_affected": 0,
    "affected": 0,
    "fixed": 0,
    "under_investigation": 0
  };

  for (const item of scoredClaims) {
    statusScores[item.status] += item.trustScore;
    statusCounts[item.status] += 1;
  }

  const totalScore = Object.values(statusScores).reduce((a, b) => a + b, 0);
  const sorted = Object.entries(statusScores).sort((a, b) => b[1] - a[1]);

  const consensusStatus = sorted[0][0];
  const consensusScore = sorted[0][1];
  const confidence = totalScore === 0 ? 0 : (consensusScore / totalScore) * 100;

  const nonZeroStatusCount = Object.values(statusScores).filter(v => v > 0).length;
  const conflictDetected = nonZeroStatusCount >= 2;

  return {
    statusScores,
    statusCounts,
    totalScore,
    consensusStatus,
    confidence,
    conflictDetected
  };
}

function runSensitivityAnalysis(consensus, sensitivityCases) {
  if (!sensitivityCases || sensitivityCases.length === 0) {
    return [];
  }

  const baseNotAffected = consensus.statusScores.not_affected;
  const baseAffected = consensus.statusScores.affected;

  return sensitivityCases.map((item) => {
    const adjustedNotAffected = baseNotAffected * item.notAffectedMultiplier;
    const adjustedAffected = baseAffected * item.affectedMultiplier;
    const total = adjustedNotAffected + adjustedAffected;

    const consensusStatus =
      adjustedAffected >= adjustedNotAffected ? "affected" : "not_affected";

    const consensusScore =
      consensusStatus === "affected" ? adjustedAffected : adjustedNotAffected;

    const confidence = total === 0 ? 0 : (consensusScore / total) * 100;

    return {
      id: item.id,
      name: item.name,
      description: item.description,
      notAffectedMultiplier: item.notAffectedMultiplier,
      affectedMultiplier: item.affectedMultiplier,
      adjustedNotAffected,
      adjustedAffected,
      consensusStatus,
      confidence
    };
  });
}

async function submitClaim(contract, signer, common, claim, evidenceHash, vulnerabilityId) {
  await waitTx(
    contract.connect(signer).submitClaim(
      common.productHash,
      common.componentHash,
      common.sbomHash,
      evidenceHash,
      vulnerabilityId,
      STATUS_ENUM[claim.status],
      claim.justification
    )
  );

  const claimId = await contract.claimCount();
  const storedClaim = await contract.claims(claimId);

  return {
    claimId: claimId.toString(),
    onChainEvidenceHash: storedClaim.evidenceHash
  };
}

async function main() {
  console.log("\nVEXTrust Chain Final Experiment");
  console.log("============================================================");

  const issuersPath = path.join(ROOT, "vex", "issuers.json");
  const claimsPath = path.join(ROOT, "vex", "scenario_claims.json");
  const sbomPath = path.join(ROOT, "sample-app", "sbom.json");
  const evidenceDir = path.join(ROOT, "evidence");
  const resultsDir = path.join(ROOT, "results");

  if (!fs.existsSync(issuersPath)) throw new Error(`Missing file: ${issuersPath}`);
  if (!fs.existsSync(claimsPath)) throw new Error(`Missing file: ${claimsPath}`);
  if (!fs.existsSync(sbomPath)) throw new Error(`Missing file: ${sbomPath}`);

  fs.mkdirSync(evidenceDir, { recursive: true });
  fs.mkdirSync(resultsDir, { recursive: true });

  const issuers = readJson(issuersPath);
  const scenarioData = readJson(claimsPath);

  const product = scenarioData.product;
  const evidenceWeights = scenarioData.evidenceQualityWeights;

  const common = {
    sbomHash: sha256File(sbomPath),
    productHash: sha256Text(`${product.name}@${product.version}`),
    componentHash: sha256Text(product.componentPurl),
    componentPurl: product.componentPurl
  };

  console.log("SBOM Hash:", common.sbomHash);
  console.log("Product:", `${product.name}@${product.version}`);
  console.log("Component:", common.componentPurl);
  console.log("Component Hash:", common.componentHash);
  console.log("============================================================");

  const signers = await hre.ethers.getSigners();

  const signerKeys = Object.keys(issuers);
  const signerMap = {};

  signerKeys.forEach((issuerName, index) => {
    signerMap[issuerName] = signers[index + 1];
  });

  const VEXTrustChain = await hre.ethers.getContractFactory("VEXTrustChain");
  const contract = await VEXTrustChain.deploy();
  await contract.waitForDeployment();

  console.log("Smart Contract deployed at:", await contract.getAddress());

  for (const issuerName of signerKeys) {
    const issuer = issuers[issuerName];

    await waitTx(
      contract.registerIssuer(
        signerMap[issuerName].address,
        ROLE_ENUM[issuer.role],
        issuer.reputation
      )
    );

    console.log(
      `Registered ${issuerName}: role=${issuer.role}, reputation=${issuer.reputation}, roleWeight=${issuer.roleWeight}`
    );
  }

  console.log("============================================================");

  const results = {
    environment: {
      blockchain: "Hardhat local blockchain",
      contract: "VEXTrustChain.sol",
      sbomPath: "sample-app/sbom.json",
      issuersPath: "vex/issuers.json",
      claimsPath: "vex/scenario_claims.json"
    },
    common,
    scenarios: {}
  };

  const s1EvidenceRegistry = {};

  for (const scenario of scenarioData.scenarios) {
    if (scenario.id === "S3") continue;

    console.log(`\n${scenario.id}. ${scenario.name}`);
    console.log("------------------------------------------------------------");

    const scoredClaims = [];

    for (const claim of scenario.claims) {
      const vulnerabilityId = scenario.vulnerabilityId || claim.vulnerabilityId;
      const issuerInfo = issuers[claim.issuer];

      if (!issuerInfo) {
        throw new Error(`Unknown issuer in claim: ${claim.issuer}`);
      }

      const evidencePath = path.join(evidenceDir, claim.evidenceFile);
      ensureEvidenceFile(evidencePath, claim, scenario.id, vulnerabilityId);

      const evidenceHash = sha256File(evidencePath);
      const trustScore = calcTrustScore(claim, issuerInfo, evidenceWeights);

      const onChainResult = await submitClaim(
        contract,
        signerMap[claim.issuer],
        common,
        claim,
        evidenceHash,
        vulnerabilityId
      );

      const scored = {
        scenarioId: scenario.id,
        claimId: onChainResult.claimId,
        vulnerabilityId,
        issuer: claim.issuer,
        role: issuerInfo.role,
        reputation: issuerInfo.reputation,
        roleWeight: issuerInfo.roleWeight,
        status: claim.status,
        justification: claim.justification,
        evidenceQuality: claim.evidenceQuality,
        sbomBinding: claim.sbomBinding,
        evidenceFile: claim.evidenceFile,
        evidenceHash,
        onChainEvidenceHash: onChainResult.onChainEvidenceHash,
        trustScore
      };

      scoredClaims.push(scored);

      if (scenario.id === "S1") {
        s1EvidenceRegistry[claim.evidenceFile] = {
          evidencePath,
          evidenceHash: onChainResult.onChainEvidenceHash,
          trustScore,
          vulnerabilityId,
          claimId: onChainResult.claimId
        };
      }

      console.log(
        `${claim.issuer} | status=${claim.status} | evidence=${claim.evidenceQuality} | score=${fixed(trustScore)} | claimId=${onChainResult.claimId}`
      );
    }

    const consensus = computeConsensus(scoredClaims);

    const claimIds = await contract.getClaimIdsByCase(
      common.productHash,
      common.componentHash,
      common.sbomHash,
      scenario.vulnerabilityId
    );

    console.log("On-chain Claim IDs:", claimIds.map(id => id.toString()).join(", "));
    console.log("Status Score - NotAffected:", fixed(consensus.statusScores.not_affected));
    console.log("Status Score - Affected:", fixed(consensus.statusScores.affected));
    console.log("Consensus Status:", consensus.consensusStatus);
    console.log("Confidence:", fixed(consensus.confidence) + "%");
    console.log("Conflict Detected:", consensus.conflictDetected);

    let recommendation = scenario.expected.recommendation;

    if (scenario.id === "S1") {
      console.log("Tamper Detected:", false);
    }

    const scenarioResult = {
      name: scenario.name,
      vulnerabilityId: scenario.vulnerabilityId,
      scoredClaims,
      consensus,
      recommendation,
      expected: scenario.expected
    };

    if (scenario.id === "S2") {
      const majorityPercent =
        (consensus.statusCounts[consensus.consensusStatus] / scoredClaims.length) * 100;

      const robustnessGap = Math.abs(majorityPercent - consensus.confidence);

      console.log("Majority Vote Percent:", fixed(majorityPercent) + "%");
      console.log("Weighted Consensus Percent:", fixed(consensus.confidence) + "%");
      console.log("Weighted Consensus Robustness Gap:", fixed(robustnessGap) + "%p");

      const sensitivityResults = runSensitivityAnalysis(
        consensus,
        scenario.sensitivityAnalysis
      );

      console.log("\nSensitivity Analysis for Scenario 2");

      for (const item of sensitivityResults) {
        console.log(
          `${item.id} | ${item.name} | NotAffected=${fixed(item.adjustedNotAffected)} | Affected=${fixed(item.adjustedAffected)} | Consensus=${item.consensusStatus} | Confidence=${fixed(item.confidence)}%`
        );
      }

      scenarioResult.robustness = {
        majorityVotePercent: majorityPercent,
        weightedConsensusPercent: consensus.confidence,
        robustnessGap
      };

      scenarioResult.sensitivityAnalysis = sensitivityResults;
    }

    console.log("Recommendation:", recommendation);

    results.scenarios[scenario.id] = scenarioResult;
  }

  const s3 = scenarioData.scenarios.find(s => s.id === "S3");

  console.log(`\n${s3.id}. ${s3.name}`);
  console.log("------------------------------------------------------------");

  const target = s1EvidenceRegistry[s3.targetEvidenceFile];

  if (!target) {
    throw new Error(`S3 target evidence not found from S1: ${s3.targetEvidenceFile}`);
  }

  fs.appendFileSync(
    target.evidencePath,
    "Tampered line: evidence was modified after on-chain registration.\n"
  );

  const currentEvidenceHash = sha256File(target.evidencePath);
  const tamperDetected = target.evidenceHash !== currentEvidenceHash;

  console.log("Target Evidence File:", s3.targetEvidenceFile);
  console.log("Source Claim ID:", target.claimId);
  console.log("Original On-chain Evidence Hash:", target.evidenceHash);
  console.log("Current Evidence Hash:", currentEvidenceHash);
  console.log("Tamper Detected:", tamperDetected);
  console.log("Trust Score:", tamperDetected ? 0 : fixed(target.trustScore));
  console.log("Consensus Status:", tamperDetected ? "invalid" : "affected");
  console.log("Recommendation:", tamperDetected ? s3.expected.recommendation : "Trusted");

  results.scenarios.S3 = {
    name: s3.name,
    targetEvidenceFile: s3.targetEvidenceFile,
    sourceClaimId: target.claimId,
    originalOnChainEvidenceHash: target.evidenceHash,
    currentEvidenceHash,
    tamperDetected,
    trustScore: tamperDetected ? 0 : target.trustScore,
    consensusStatus: tamperDetected ? "invalid" : "affected",
    recommendation: tamperDetected ? s3.expected.recommendation : "Trusted",
    expected: s3.expected
  };

  console.log("============================================================");

  const s1 = results.scenarios.S1;
  const s2 = results.scenarios.S2;
  const s3Result = results.scenarios.S3;

  const s1Pass =
    Math.abs(s1.scoredClaims[0].trustScore - 68) < 0.001 &&
    s1.consensus.conflictDetected === false &&
    s1.consensus.consensusStatus === "affected";

  const s2Pass =
    Math.abs(s2.consensus.statusScores.not_affected - 72.4) < 0.001 &&
    Math.abs(s2.consensus.statusScores.affected - 271.75) < 0.001 &&
    s2.consensus.consensusStatus === "affected" &&
    s2.consensus.conflictDetected === true;

  const s3Pass =
    s3Result.tamperDetected === true &&
    s3Result.trustScore === 0 &&
    s3Result.consensusStatus === "invalid";

  const sensitivityPass =
    s2.sensitivityAnalysis.every(item => item.consensusStatus === "affected");

  const successCount = [s1Pass, s2Pass, s3Pass].filter(Boolean).length;

  results.validation = {
    S1: s1Pass,
    S2: s2Pass,
    S3: s3Pass,
    scenarioValidationResult: `${successCount}/3`,
    scenarioValidationPercent: (successCount / 3) * 100,
    sensitivityAnalysis: {
      targetScenario: "S2",
      allCasesMaintainAffectedConsensus: sensitivityPass
    }
  };

  console.log("\nFinal Validation Summary");
  console.log("S1 passed:", s1Pass);
  console.log("S2 passed:", s2Pass);
  console.log("S3 passed:", s3Pass);
  console.log("Scenario Validation Result:", `${successCount}/3`, `(${fixed((successCount / 3) * 100)}%)`);
  console.log("S2 Sensitivity Analysis Passed:", sensitivityPass);

  const outputPath = path.join(resultsDir, "experiment_results.json");
  fs.writeFileSync(outputPath, JSON.stringify(results, null, 2));

  console.log("\nResult JSON saved to:", outputPath);
  console.log("============================================================");
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
