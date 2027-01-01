const fs = require("fs");
const path = require("path");
const hre = require("hardhat");

const DAY = 24 * 60 * 60;

async function main() {
  const votingPeriod = Number(process.env.VOTING_PERIOD_SECONDS || 7 * DAY);
  const [admin, organizationA, organizationB, organizationC] =
    await hre.ethers.getSigners();
  const factory = await hre.ethers.getContractFactory("CTIValidation");
  const validation = await factory.deploy(votingPeriod);
  await validation.waitForDeployment();
  const receipt = await validation.deploymentTransaction().wait();

  for (const organization of [organizationA, organizationB, organizationC]) {
    const transaction = await validation.registerOrganization(organization.address);
    await transaction.wait();
  }

  const deployment = {
    contract: "CTIValidation",
    address: await validation.getAddress(),
    chainId: Number((await hre.ethers.provider.getNetwork()).chainId),
    // Identifie ce déploiement : un nœud redémarré réattribue la même adresse.
    deploymentId: receipt.blockHash,
    blockNumber: receipt.blockNumber,
    votingPeriodSeconds: votingPeriod,
    admin: admin.address,
    organizations: {
      A: organizationA.address,
      B: organizationB.address,
      C: organizationC.address
    },
    abi: (await hre.artifacts.readArtifact("CTIValidation")).abi
  };

  // Lu par le backend Python : aucune adresse à recopier à la main.
  const target =
    process.env.DEPLOYMENT_FILE ||
    path.join(__dirname, "..", "deployments", `${hre.network.name}.json`);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, JSON.stringify(deployment, null, 2));

  console.log(`CTIValidation : ${deployment.address}`);
  console.log(`Admin         : ${admin.address}`);
  for (const [name, address] of Object.entries(deployment.organizations)) {
    console.log(`Organisation ${name}: ${address}`);
  }
  console.log(`Fichier       : ${target}`);
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
