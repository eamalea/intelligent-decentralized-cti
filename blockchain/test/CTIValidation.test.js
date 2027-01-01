const { expect } = require("chai");
const { ethers, network } = require("hardhat");

const DAY = 24 * 60 * 60;
const Status = { Pending: 0n, Validated: 1n, Rejected: 2n, Disputed: 3n, Incomplete: 4n };

describe("CTIValidation", function () {
  let contract;
  let admin;
  let organizationA;
  let organizationB;
  let organizationC;
  let unauthorized;

  const reportHash = ethers.sha256(ethers.toUtf8Bytes("canonical-report"));

  async function deployAndRegister() {
    [admin, organizationA, organizationB, organizationC, unauthorized] =
      await ethers.getSigners();
    const factory = await ethers.getContractFactory("CTIValidation", admin);
    contract = await factory.deploy(7 * DAY);
    await contract.waitForDeployment();

    await contract.registerOrganization(organizationA.address);
    await contract.registerOrganization(organizationB.address);
    await contract.registerOrganization(organizationC.address);
  }

  beforeEach(async function () {
    await deployAndRegister();
  });

  describe("organization registration", function () {
    it("allows only the owner to register up to three distinct organizations", async function () {
      await expect(
        contract.connect(unauthorized).registerOrganization(unauthorized.address)
      ).to.be.revertedWith("Only owner");

      await expect(
        contract.registerOrganization(organizationA.address)
      ).to.be.revertedWith("Organization already registered");

      await expect(
        contract.registerOrganization(ethers.ZeroAddress)
      ).to.be.revertedWith("Invalid organization");

      await expect(
        contract.registerOrganization(unauthorized.address)
      ).to.be.revertedWith("Organization limit reached");
    });
  });

  describe("report submission", function () {
    it("requires three registered organizations and an authorized submitter", async function () {
      const factory = await ethers.getContractFactory("CTIValidation", admin);
      const uninitializedContract = await factory.deploy(7 * DAY);
      await uninitializedContract.waitForDeployment();

      await expect(
        uninitializedContract
          .connect(organizationA)
          .submitReport(reportHash)
      ).to.be.revertedWith("Organization not registered");

      await uninitializedContract.registerOrganization(organizationA.address);
      await expect(
        uninitializedContract
          .connect(organizationA)
          .submitReport(reportHash)
      ).to.be.revertedWith("Three organizations required");

      await expect(
        contract.connect(unauthorized).submitReport(reportHash)
      ).to.be.revertedWith("Organization not registered");
    });

    it("stores the hash and fixes the two validators at submission time", async function () {
      await expect(
        contract.connect(organizationA).submitReport(reportHash)
      )
        .to.emit(contract, "ReportSubmitted")
        .withArgs(1n, reportHash, organizationA.address);

      const report = await contract.getReport(1n);
      expect(report.reportHash).to.equal(reportHash);
      expect(report.submitter).to.equal(organizationA.address);
      expect(report.status).to.equal(0n);
      expect(report.eligibleVotes).to.equal(2n);
      expect(await contract.isEligibleVoter(1n, organizationA.address)).to.equal(
        false
      );
      expect(await contract.isEligibleVoter(1n, organizationB.address)).to.equal(
        true
      );
      expect(await contract.isEligibleVoter(1n, organizationC.address)).to.equal(
        true
      );
    });

    it("rejects an empty report hash", async function () {
      await expect(
        contract.connect(organizationA).submitReport(ethers.ZeroHash)
      ).to.be.revertedWith("Invalid report hash");
    });
  });

  describe("voting and finalization", function () {
    beforeEach(async function () {
      await contract.connect(organizationA).submitReport(reportHash);
    });

    it("rejects unauthorized, self, and duplicate votes", async function () {
      await expect(
        contract.connect(organizationA).voteReport(1n, true)
      ).to.be.revertedWith("Self-validation forbidden");

      await expect(
        contract.connect(unauthorized).voteReport(1n, true)
      ).to.be.revertedWith("Not an eligible voter");

      await contract.connect(organizationB).voteReport(1n, true);
      await expect(
        contract.connect(organizationB).voteReport(1n, false)
      ).to.be.revertedWith("Organization already voted");

      expect(await contract.getReportStatus(1n)).to.equal(0n);
    });

    it("validates when both eligible organizations approve", async function () {
      await contract.connect(organizationB).voteReport(1n, true);

      await expect(
        contract.connect(organizationC).voteReport(1n, true)
      )
        .to.emit(contract, "ReportFinalized")
        .withArgs(1n, 1n, 2n, 0n);

      expect(await contract.getReportStatus(1n)).to.equal(1n);
    });

    it("rejects when both eligible organizations reject", async function () {
      await contract.connect(organizationB).voteReport(1n, false);
      await contract.connect(organizationC).voteReport(1n, false);

      expect(await contract.getReportStatus(1n)).to.equal(2n);
    });

    it("marks split votes as disputed and rejects a changed vote", async function () {
      await contract.connect(organizationB).voteReport(1n, true);
      await expect(
        contract.connect(organizationC).voteReport(1n, false)
      )
        .to.emit(contract, "ReportFinalized")
        .withArgs(1n, 3n, 1n, 1n);

      expect(await contract.getReportStatus(1n)).to.equal(3n);
      await expect(
        contract.connect(organizationB).voteReport(1n, true)
      ).to.be.revertedWith("Organization already voted");
    });

    it("rejects votes for unknown reports", async function () {
      await expect(
        contract.connect(organizationB).voteReport(2n, true)
      ).to.be.revertedWith("Report not found");
    });
  });

  async function passDeadline() {
    await network.provider.send("evm_increaseTime", [7 * DAY + 1]);
    await network.provider.send("evm_mine");
  }

  async function decide(id, voteB, voteC) {
    await contract.connect(organizationB).voteReport(id, voteB);
    await contract.connect(organizationC).voteReport(id, voteC);
  }

  const hashOf = (value) => ethers.sha256(ethers.toUtf8Bytes(value));

  describe("integrity", function () {
    it("accepts the original hash and rejects the hash of a modified report", async function () {
      await contract.connect(organizationA).submitReport(reportHash);
      expect(await contract.verifyReport(1n, reportHash)).to.equal(true);
      expect(await contract.verifyReport(1n, hashOf("canonical-report "))).to.equal(false);
      await expect(contract.verifyReport(9n, reportHash)).to.be.revertedWith(
        "Report not found"
      );
    });

    it("refuses the same hash twice while pending or decided", async function () {
      await contract.connect(organizationA).submitReport(reportHash);
      await expect(
        contract.connect(organizationA).submitReport(reportHash)
      ).to.be.revertedWith("Report already submitted");
      await decide(1n, true, true);
      await expect(
        contract.connect(organizationB).submitReport(reportHash)
      ).to.be.revertedWith("Report already submitted");
    });
  });

  describe("disagreement and incomplete votes", function () {
    it("gives a disputed report one more round, for its submitter only", async function () {
      await contract.connect(organizationA).submitReport(reportHash);
      await decide(1n, true, false);
      await expect(
        contract.connect(organizationB).submitReport(reportHash)
      ).to.be.revertedWith("Only original submitter");

      await contract.connect(organizationA).submitReport(reportHash);
      const second = await contract.getReport(2n);
      expect(second.round).to.equal(2n);
      expect(second.status).to.equal(Status.Pending);
      expect(await contract.latestReportOf(reportHash)).to.equal(2n);
      // La première décision reste consultable.
      expect(await contract.getReportStatus(1n)).to.equal(Status.Disputed);

      await decide(2n, false, true);
      await expect(
        contract.connect(organizationA).submitReport(reportHash)
      ).to.be.revertedWith("No voting round left");
    });

    it("finalizes as incomplete only after the deadline", async function () {
      await contract.connect(organizationA).submitReport(reportHash);
      await contract.connect(organizationB).voteReport(1n, true);
      await expect(
        contract.connect(organizationA).finalizeReport(1n)
      ).to.be.revertedWith("Voting period is open");

      await passDeadline();
      await expect(
        contract.connect(organizationC).voteReport(1n, true)
      ).to.be.revertedWith("Voting period is over");
      await expect(
        contract.connect(unauthorized).finalizeReport(1n)
      ).to.be.revertedWith("Organization not registered");
      await expect(contract.connect(organizationA).finalizeReport(1n))
        .to.emit(contract, "ReportFinalized")
        .withArgs(1n, Status.Incomplete, 1n, 0n);
      // Seule l'organisation qui n'a pas voté est pénalisée.
      expect(await contract.getReputation(organizationA.address)).to.equal(50n);
      expect(await contract.getReputation(organizationB.address)).to.equal(50n);
      expect(await contract.getReputation(organizationC.address)).to.equal(48n);
    });

    it("refuses to finalize a report that is already decided or unknown", async function () {
      await contract.connect(organizationA).submitReport(reportHash);
      await decide(1n, true, true);
      await expect(
        contract.connect(organizationA).finalizeReport(1n)
      ).to.be.revertedWith("Report is not pending");
      await expect(
        contract.connect(organizationA).finalizeReport(7n)
      ).to.be.revertedWith("Report not found");
    });
  });

  describe("votes", function () {
    it("exposes who voted and how", async function () {
      await contract.connect(organizationA).submitReport(reportHash);
      await contract.connect(organizationB).voteReport(1n, false);
      expect(await contract.getVote(1n, organizationA.address)).to.deep.equal([false, false, false]);
      expect(await contract.getVote(1n, organizationB.address)).to.deep.equal([true, true, false]);
      expect(await contract.getVote(1n, organizationC.address)).to.deep.equal([true, false, false]);
    });
  });

  describe("reputation", function () {
    const reputations = async () =>
      Promise.all(
        [organizationA, organizationB, organizationC].map((o) =>
          contract.getReputation(o.address)
        )
      );

    it("starts neutral and is unknown for an unregistered account", async function () {
      expect(await reputations()).to.deep.equal([50n, 50n, 50n]);
      await expect(
        contract.getReputation(unauthorized.address)
      ).to.be.revertedWith("Organization not registered");
    });

    it("rewards a validated report and the consensus voters", async function () {
      await contract.connect(organizationA).submitReport(reportHash);
      await contract.connect(organizationB).voteReport(1n, true);
      await expect(contract.connect(organizationC).voteReport(1n, true))
        .to.emit(contract, "ReputationChanged")
        .withArgs(organizationA.address, 1n, 50n, 55n, "REPORT_VALIDATED");
      expect(await reputations()).to.deep.equal([55n, 52n, 52n]);
    });

    it("penalizes a rejected report and ignores a dispute", async function () {
      await contract.connect(organizationA).submitReport(reportHash);
      await decide(1n, false, false);
      expect(await reputations()).to.deep.equal([42n, 52n, 52n]);

      await contract.connect(organizationA).submitReport(hashOf("other"));
      await decide(2n, true, false);
      expect(await reputations()).to.deep.equal([42n, 52n, 52n]);
    });

    it("freezes the submitter reputation at submission time", async function () {
      await contract.connect(organizationA).submitReport(reportHash);
      await decide(1n, true, true);
      await contract.connect(organizationA).submitReport(hashOf("second"));
      expect((await contract.getReport(1n)).submitterReputation).to.equal(50n);
      expect((await contract.getReport(2n)).submitterReputation).to.equal(55n);
    });

    it("never leaves the [10, 90] bounds", async function () {
      for (let i = 1; i <= 25; i++) {
        await contract.connect(organizationA).submitReport(hashOf(`bad-${i}`));
        await decide(BigInt(i), false, false);
      }
      expect(await reputations()).to.deep.equal([10n, 90n, 90n]);
    });
  });
});
