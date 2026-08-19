// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract VEXTrustChain {
    enum Role {
        Unknown,
        Vendor,
        Researcher,
        CERT,
        Auditor
    }

    enum Status {
        NotAffected,
        Affected,
        Fixed,
        UnderInvestigation
    }

    struct Issuer {
        Role role;
        uint256 reputation;
        bool registered;
    }

    struct VEXClaim {
        uint256 id;
        address issuer;
        bytes32 productHash;
        bytes32 componentHash;
        bytes32 sbomHash;
        bytes32 evidenceHash;
        string vulnerabilityId;
        Status status;
        string justification;
        uint256 timestamp;
    }

    address public owner;
    uint256 public claimCount;

    mapping(address => Issuer) public issuers;
    mapping(uint256 => VEXClaim) public claims;
    mapping(bytes32 => uint256[]) private claimsByCase;

    event IssuerRegistered(address indexed issuer, Role role, uint256 reputation);

    event VEXClaimSubmitted(
        uint256 indexed claimId,
        address indexed issuer,
        string vulnerabilityId,
        Status status,
        bytes32 sbomHash,
        bytes32 evidenceHash
    );

    modifier onlyOwner() {
        require(msg.sender == owner, "Only owner");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function registerIssuer(
        address _issuer,
        Role _role,
        uint256 _reputation
    ) external onlyOwner {
        require(_reputation <= 100, "Invalid reputation");

        issuers[_issuer] = Issuer({
            role: _role,
            reputation: _reputation,
            registered: true
        });

        emit IssuerRegistered(_issuer, _role, _reputation);
    }

    function submitClaim(
        bytes32 _productHash,
        bytes32 _componentHash,
        bytes32 _sbomHash,
        bytes32 _evidenceHash,
        string calldata _vulnerabilityId,
        Status _status,
        string calldata _justification
    ) external {
        require(issuers[msg.sender].registered, "Issuer not registered");
        require(bytes(_justification).length > 0, "Justification required");

        claimCount += 1;

        claims[claimCount] = VEXClaim({
            id: claimCount,
            issuer: msg.sender,
            productHash: _productHash,
            componentHash: _componentHash,
            sbomHash: _sbomHash,
            evidenceHash: _evidenceHash,
            vulnerabilityId: _vulnerabilityId,
            status: _status,
            justification: _justification,
            timestamp: block.timestamp
        });

        bytes32 caseKey = makeCaseKey(
            _productHash,
            _componentHash,
            _sbomHash,
            _vulnerabilityId
        );

        claimsByCase[caseKey].push(claimCount);

        emit VEXClaimSubmitted(
            claimCount,
            msg.sender,
            _vulnerabilityId,
            _status,
            _sbomHash,
            _evidenceHash
        );
    }

    function makeCaseKey(
        bytes32 _productHash,
        bytes32 _componentHash,
        bytes32 _sbomHash,
        string calldata _vulnerabilityId
    ) public pure returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                _productHash,
                _componentHash,
                _sbomHash,
                _vulnerabilityId
            )
        );
    }

    function getClaimIdsByCase(
        bytes32 _productHash,
        bytes32 _componentHash,
        bytes32 _sbomHash,
        string calldata _vulnerabilityId
    ) external view returns (uint256[] memory) {
        bytes32 caseKey = makeCaseKey(
            _productHash,
            _componentHash,
            _sbomHash,
            _vulnerabilityId
        );

        return claimsByCase[caseKey];
    }
}
