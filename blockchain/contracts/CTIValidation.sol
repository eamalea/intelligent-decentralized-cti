// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title CTIValidation - validation collaborative de rapports CTI
/// @notice Conserve uniquement des empreintes SHA-256, des adresses, des votes, des statuts
///         et des réputations. Aucun contenu de rapport n'est écrit sur la chaîne.
contract CTIValidation {
    uint256 public constant ORGANIZATION_LIMIT = 3;
    /// Un désaccord ou un vote incomplet peut être rejoué une seule fois.
    uint8 public constant MAX_ROUNDS = 2;

    // --- réputation : échelle 0-100, bornée à [10, 90] ---------------------------
    // Les bornes évitent qu'une organisation domine durablement ou soit exclue à vie.
    uint8 public constant REPUTATION_INITIAL = 50;
    uint8 public constant REPUTATION_MIN = 10;
    uint8 public constant REPUTATION_MAX = 90;
    int8 public constant DELTA_REPORT_VALIDATED = 5;
    int8 public constant DELTA_REPORT_REJECTED = -8;
    int8 public constant DELTA_VOTE_CONSENSUS = 2;
    int8 public constant DELTA_VOTE_MISSED = -2;

    enum Status {
        Pending,
        Validated,
        Rejected,
        Disputed,
        Incomplete
    }

    struct Report {
        bytes32 reportHash;
        address submitter;
        Status status;
        uint8 approvals;
        uint8 rejections;
        uint8 votesCast;
        uint8 eligibleVotes;
        uint8 round;
        uint8 submitterReputation; // réputation de l'émetteur figée à la soumission
        uint64 submittedAt;
        uint64 votingDeadline;
        uint64 finalizedAt;
    }

    address public immutable owner;
    uint256 public immutable votingPeriod;
    uint256 public reportCount;
    address[] private organizations;

    mapping(address => bool) public isOrganization;
    mapping(address => uint8) private reputation;
    mapping(uint256 => Report) private reports;
    /// Dernier identifiant attribué à une empreinte (0 = jamais soumise).
    mapping(bytes32 => uint256) public latestReportOf;
    mapping(uint256 => mapping(address => bool)) public isEligibleVoter;
    mapping(uint256 => mapping(address => bool)) public hasVoted;
    mapping(uint256 => mapping(address => bool)) private approvedBy;

    event OrganizationRegistered(address indexed organization);
    event ReportSubmitted(
        uint256 indexed reportId,
        bytes32 indexed reportHash,
        address indexed submitter
    );
    event VoteCast(
        uint256 indexed reportId,
        address indexed organization,
        bool approve
    );
    event ReportFinalized(
        uint256 indexed reportId,
        Status status,
        uint8 approvals,
        uint8 rejections
    );
    event ReputationChanged(
        address indexed organization,
        uint256 indexed reportId,
        uint8 previousValue,
        uint8 newValue,
        string reason
    );

    modifier onlyOwner() {
        require(msg.sender == owner, "Only owner");
        _;
    }

    modifier reportExists(uint256 reportId) {
        require(reportId != 0 && reportId <= reportCount, "Report not found");
        _;
    }

    constructor(uint256 votingPeriodSeconds) {
        require(votingPeriodSeconds > 0, "Invalid voting period");
        owner = msg.sender;
        votingPeriod = votingPeriodSeconds;
    }

    // ------------------------------------------------------------ organisations

    function registerOrganization(address organization) external onlyOwner {
        require(organization != address(0), "Invalid organization");
        require(!isOrganization[organization], "Organization already registered");
        require(
            organizations.length < ORGANIZATION_LIMIT,
            "Organization limit reached"
        );

        isOrganization[organization] = true;
        reputation[organization] = REPUTATION_INITIAL;
        organizations.push(organization);
        emit OrganizationRegistered(organization);
    }

    // --------------------------------------------------------------- soumission

    function submitReport(bytes32 reportHash) external returns (uint256 reportId) {
        require(isOrganization[msg.sender], "Organization not registered");
        require(
            organizations.length == ORGANIZATION_LIMIT,
            "Three organizations required"
        );
        require(reportHash != bytes32(0), "Invalid report hash");

        uint8 round = 1;
        uint256 previousId = latestReportOf[reportHash];
        if (previousId != 0) {
            Report storage previous = reports[previousId];
            require(
                previous.status == Status.Disputed ||
                    previous.status == Status.Incomplete,
                "Report already submitted"
            );
            require(previous.submitter == msg.sender, "Only original submitter");
            require(previous.round < MAX_ROUNDS, "No voting round left");
            round = previous.round + 1;
        }

        reportId = ++reportCount;
        latestReportOf[reportHash] = reportId;

        Report storage report = reports[reportId];
        report.reportHash = reportHash;
        report.submitter = msg.sender;
        report.status = Status.Pending;
        report.round = round;
        report.submitterReputation = reputation[msg.sender];
        report.submittedAt = uint64(block.timestamp);
        report.votingDeadline = uint64(block.timestamp + votingPeriod);

        for (uint256 i = 0; i < organizations.length; i++) {
            address organization = organizations[i];
            if (organization != msg.sender) {
                isEligibleVoter[reportId][organization] = true;
                report.eligibleVotes++;
            }
        }

        emit ReportSubmitted(reportId, reportHash, msg.sender);
    }

    // --------------------------------------------------------- vote et décision

    function voteReport(
        uint256 reportId,
        bool approve
    ) external reportExists(reportId) {
        Report storage report = reports[reportId];
        require(msg.sender != report.submitter, "Self-validation forbidden");
        require(isEligibleVoter[reportId][msg.sender], "Not an eligible voter");
        require(!hasVoted[reportId][msg.sender], "Organization already voted");
        require(report.status == Status.Pending, "Report is not pending");
        require(block.timestamp <= report.votingDeadline, "Voting period is over");

        hasVoted[reportId][msg.sender] = true;
        approvedBy[reportId][msg.sender] = approve;
        report.votesCast++;

        if (approve) {
            report.approvals++;
        } else {
            report.rejections++;
        }

        emit VoteCast(reportId, msg.sender, approve);

        // Tous les validateurs se sont exprimés : la décision est immédiate.
        if (report.votesCast == report.eligibleVotes) {
            _finalize(reportId, report);
        }
    }

    /// @notice Clôture un rapport dont le délai de vote est dépassé sans quorum.
    /// @dev Avec deux votes, la finalisation est déjà faite par voteReport.
    function finalizeReport(uint256 reportId) external reportExists(reportId) {
        require(isOrganization[msg.sender], "Organization not registered");
        Report storage report = reports[reportId];
        require(report.status == Status.Pending, "Report is not pending");
        require(block.timestamp > report.votingDeadline, "Voting period is open");
        _finalize(reportId, report);
    }

    function _finalize(uint256 reportId, Report storage report) private {
        if (report.votesCast < report.eligibleVotes) {
            report.status = Status.Incomplete;
        } else if (report.approvals > report.rejections) {
            report.status = Status.Validated;
        } else if (report.approvals < report.rejections) {
            report.status = Status.Rejected;
        } else {
            report.status = Status.Disputed;
        }
        report.finalizedAt = uint64(block.timestamp);

        emit ReportFinalized(
            reportId,
            report.status,
            report.approvals,
            report.rejections
        );
        _applyReputation(reportId, report);
    }

    // --------------------------------------------------------------- réputation

    function _applyReputation(uint256 reportId, Report storage report) private {
        Status status = report.status;
        // Un désaccord ne prouve l'erreur de personne : aucune réputation ne change.
        if (status == Status.Disputed) return;

        if (status == Status.Incomplete) {
            for (uint256 i = 0; i < organizations.length; i++) {
                address missing = organizations[i];
                if (
                    isEligibleVoter[reportId][missing] &&
                    !hasVoted[reportId][missing]
                ) {
                    _changeReputation(missing, reportId, DELTA_VOTE_MISSED, "VOTE_MISSED");
                }
            }
            return;
        }

        bool validated = status == Status.Validated;
        _changeReputation(
            report.submitter,
            reportId,
            validated ? DELTA_REPORT_VALIDATED : DELTA_REPORT_REJECTED,
            validated ? "REPORT_VALIDATED" : "REPORT_REJECTED"
        );
        for (uint256 i = 0; i < organizations.length; i++) {
            address voter = organizations[i];
            if (
                hasVoted[reportId][voter] &&
                approvedBy[reportId][voter] == validated
            ) {
                _changeReputation(voter, reportId, DELTA_VOTE_CONSENSUS, "VOTE_CONSENSUS");
            }
        }
    }

    function _changeReputation(
        address organization,
        uint256 reportId,
        int8 delta,
        string memory reason
    ) private {
        uint8 previousValue = reputation[organization];
        int16 next = int16(uint16(previousValue)) + delta;
        if (next < int16(uint16(REPUTATION_MIN))) next = int16(uint16(REPUTATION_MIN));
        if (next > int16(uint16(REPUTATION_MAX))) next = int16(uint16(REPUTATION_MAX));
        uint8 newValue = uint8(uint16(next));
        reputation[organization] = newValue;
        emit ReputationChanged(organization, reportId, previousValue, newValue, reason);
    }

    function getReputation(address organization) external view returns (uint8) {
        require(isOrganization[organization], "Organization not registered");
        return reputation[organization];
    }

    // ----------------------------------------------------------------- lectures

    function getReport(
        uint256 reportId
    ) external view reportExists(reportId) returns (Report memory) {
        return reports[reportId];
    }

    function getReportStatus(
        uint256 reportId
    ) external view reportExists(reportId) returns (Status) {
        return reports[reportId].status;
    }

    function getVote(
        uint256 reportId,
        address organization
    )
        external
        view
        reportExists(reportId)
        returns (bool eligible, bool voted, bool approve)
    {
        return (
            isEligibleVoter[reportId][organization],
            hasVoted[reportId][organization],
            approvedBy[reportId][organization]
        );
    }

    /// @notice Compare une empreinte recalculée hors chaîne à celle enregistrée.
    function verifyReport(
        uint256 reportId,
        bytes32 candidateHash
    ) external view reportExists(reportId) returns (bool) {
        return reports[reportId].reportHash == candidateHash;
    }

    function getOrganizations() external view returns (address[] memory) {
        return organizations;
    }
}
