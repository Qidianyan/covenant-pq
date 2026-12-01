// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import "./IQorePrecompiles.sol";

/// @title AgentCovenantVault
/// @notice Fail-closed post-quantum treasury & execution covenant for autonomous AI agents on QoreChain.
/// @dev Closes QoreChain authenticator gaps (ERC-20 msg.Value==0 blind spot, disabled-rule bypass)
///      while enforcing dual-layer ML-DSA-87 authorization via 0x0a01/0x0a02 precompiles,
///      4-byte selector firewalls, bounded agent leases, and SHAKE-256 flight-recorder anchors.
contract AgentCovenantVault {
    address public constant PQC_VERIFY_PRECOMPILE = 0x0000000000000000000000000000000000000a01;
    address public constant PQC_KEY_STATUS_PRECOMPILE = 0x0000000000000000000000000000000000000a02;
    uint8 public constant ML_DSA_87_ALGO_ID = 1;
    uint256 public constant MAX_LEASE_TTL = 30 days;
    uint256 public constant EPOCH_DURATION = 1 days;

    bytes4 public constant SEL_APPROVE = 0x095ea7b3;
    bytes4 public constant SEL_SET_APPROVAL_FOR_ALL = 0xa22cb465;
    bytes4 public constant SEL_INCREASE_ALLOWANCE = 0x39509351;
    bytes4 public constant SEL_ERC20_TRANSFER = 0xa9059cbb;
    bytes4 public constant SEL_ERC20_TRANSFER_FROM = 0x23b872dd;
    bytes4 public constant SEL_ERC721_SAFE_TRANSFER_FROM = 0x42842e0e;
    bytes4 public constant SEL_ERC721_SAFE_TRANSFER_FROM_DATA = 0xb88d4fde;

    error UnauthorizedOwner();
    error UnauthorizedAgent();
    error VaultFrozen();
    error LeaseExpired();
    error LeaseTooLong();
    error InvalidAddress();
    error InvalidBounds();
    error TokenNotPermitted();
    error TokenNotContract();
    error ExceedsPerTxCap();
    error ExceedsEpochCap();
    error ExceedsTxLimit();
    error TargetNotAllowed();
    error SelectorBlocked();
    error SelectorNotAllowed();
    error MalformedCalldata();
    error InvalidPqcSignature();
    error UnsupportedPqcScheme();
    error InvalidPqcPublicKey();
    error OwnerPqcKeyNotProven();
    error InvalidNonce();
    error DeadlineExpired();
    error ReentrancyBlocked();
    error InsufficientVaultBalance();
    error ExternalCallFailed();

    struct TokenCovenant {
        bool permitted;
        uint256 perTxCap;
        uint256 epochCap;
        uint256 currentEpoch;
        uint256 epochSpent;
    }

    struct ExecutionWindowStats {
        uint256 currentEpoch;
        uint256 epochTxCount;
        uint256 maxTxPerEpoch;
        uint256 totalExecutions;
    }

    address public immutable owner;
    string public nativeChainId;
    bytes32 public ownerPqcKeyHash;
    bool public enforceOnChainPqcKeyStatus;

    address public agentController;
    uint256 public leaseExpiry;
    bool public frozen;

    uint256 public maxTxPerEpoch;
    uint256 public currentEpoch;
    uint256 public epochTxCount;
    uint256 public totalExecutions;

    uint256 public pqcNonce;
    bytes32 public lastReceiptCommitment;

    uint256 private _locked = 1;

    mapping(address => TokenCovenant) public tokenCovenants;
    mapping(address => bool) public allowedTargets;
    mapping(bytes4 => bool) public blockedSelectors;
    mapping(address => mapping(bytes4 => bool)) public allowedTargetSelectors;

    event VaultInitialized(
        address indexed owner,
        address indexed agentController,
        bytes32 ownerPqcKeyHash,
        uint256 leaseExpiry
    );
    event TokenCovenantUpdated(
        address indexed token,
        bool permitted,
        uint256 perTxCap,
        uint256 epochCap
    );
    event TargetPermissionUpdated(address indexed target, bool allowed);
    event TargetSelectorUpdated(address indexed target, bytes4 indexed selector, bool allowed);
    event SelectorBlocklistUpdated(bytes4 indexed selector, bool blocked);
    event AgentLeaseUpdated(
        address indexed agentController,
        uint256 leaseExpiry,
        uint256 maxTxPerEpoch
    );
    event EmergencyFrozen(address indexed actor, bool byPqcOrder, bytes32 indexed receiptCommitment);
    event EmergencyUnfrozen(address indexed actor);
    event OwnerPqcKeyRotated(
        bytes32 indexed previousPqcKeyHash,
        bytes32 indexed newPqcKeyHash,
        uint8 scheme
    );
    event CovenantExecutionRecorded(
        uint256 indexed executionId,
        address indexed agent,
        address indexed target,
        address token,
        uint256 amount,
        bytes4 selector,
        bytes32 receiptCommitment
    );

    modifier nonReentrant() {
        if (_locked != 1) revert ReentrancyBlocked();
        _locked = 2;
        _;
        _locked = 1;
    }

    modifier onlyOwner() {
        if (msg.sender != owner) revert UnauthorizedOwner();
        _;
    }

    modifier onlyActiveAgent() {
        if (frozen) revert VaultFrozen();
        if (msg.sender != agentController) revert UnauthorizedAgent();
        if (block.timestamp > leaseExpiry) revert LeaseExpired();
        _;
    }

    constructor(
        string memory _nativeChainId,
        bytes32 _ownerPqcKeyHash,
        address _agentController,
        uint256 _leaseSeconds,
        uint256 _maxTxPerEpoch,
        uint256 _nativePerTxCap,
        uint256 _nativeEpochCap,
        bool _enforceOnChainPqcKeyStatus
    ) {
        if (_agentController == address(0) || _ownerPqcKeyHash == bytes32(0)) {
            revert InvalidAddress();
        }
        if (_leaseSeconds == 0 || _leaseSeconds > MAX_LEASE_TTL) {
            revert LeaseTooLong();
        }
        if (_maxTxPerEpoch == 0 || _nativePerTxCap > _nativeEpochCap) {
            revert InvalidBounds();
        }

        owner = msg.sender;
        nativeChainId = _nativeChainId;
        ownerPqcKeyHash = _ownerPqcKeyHash;
        enforceOnChainPqcKeyStatus = _enforceOnChainPqcKeyStatus;

        agentController = _agentController;
        leaseExpiry = block.timestamp + _leaseSeconds;
        maxTxPerEpoch = _maxTxPerEpoch;
        currentEpoch = block.timestamp / EPOCH_DURATION;

        // Fail-closed baseline: permit native QOR within explicit caps, block ERC-20/721 approvals & raw transfer bypasses.
        tokenCovenants[address(0)] = TokenCovenant({
            permitted: _nativeEpochCap > 0,
            perTxCap: _nativePerTxCap,
            epochCap: _nativeEpochCap,
            currentEpoch: currentEpoch,
            epochSpent: 0
        });

        blockedSelectors[SEL_APPROVE] = true;
        blockedSelectors[SEL_SET_APPROVAL_FOR_ALL] = true;
        blockedSelectors[SEL_INCREASE_ALLOWANCE] = true;
        blockedSelectors[SEL_ERC20_TRANSFER] = true;
        blockedSelectors[SEL_ERC20_TRANSFER_FROM] = true;
        blockedSelectors[SEL_ERC721_SAFE_TRANSFER_FROM] = true;
        blockedSelectors[SEL_ERC721_SAFE_TRANSFER_FROM_DATA] = true;

        emit VaultInitialized(owner, _agentController, _ownerPqcKeyHash, leaseExpiry);
        emit TokenCovenantUpdated(
            address(0),
            _nativeEpochCap > 0,
            _nativePerTxCap,
            _nativeEpochCap
        );
    }

    receive() external payable {}

    /// @notice Returns true for token transfer/approval selectors permanently banned from executeGuardedCall.
    function isImmutableBlockedSelector(bytes4 selector) public pure returns (bool) {
        return
            selector == SEL_APPROVE ||
            selector == SEL_SET_APPROVAL_FOR_ALL ||
            selector == SEL_INCREASE_ALLOWANCE ||
            selector == SEL_ERC20_TRANSFER ||
            selector == SEL_ERC20_TRANSFER_FROM ||
            selector == SEL_ERC721_SAFE_TRANSFER_FROM ||
            selector == SEL_ERC721_SAFE_TRANSFER_FROM_DATA;
    }

    /// @notice Returns the current epoch index and remaining execution quota.
    function getWindowStats() external view returns (ExecutionWindowStats memory stats) {
        uint256 epochNow = block.timestamp / EPOCH_DURATION;
        uint256 used = (epochNow == currentEpoch) ? epochTxCount : 0;
        stats = ExecutionWindowStats({
            currentEpoch: epochNow,
            epochTxCount: used,
            maxTxPerEpoch: maxTxPerEpoch,
            totalExecutions: totalExecutions
        });
    }

    /// @notice Builds the exact QoreSign `qorechain-msg-v1|<chainId>|<payload>` message bytes for a command digest.
    function buildAuthenticatedMessage(
        string memory actionLabel,
        bytes32 actionDigest
    ) public view returns (bytes memory) {
        return
            abi.encodePacked(
                "qorechain-msg-v1|",
                nativeChainId,
                "|CovenantPQ v1|",
                actionLabel,
                "|vault=0x",
                _toHex20(address(this)),
                "|digest=0x",
                _toHex32(actionDigest)
            );
    }

    /// @notice Updates ERC-20 or native QOR covenant caps, authenticated by the owner's ML-DSA-87 signature.
    function setTokenCovenantWithPqc(
        address token,
        bool permitted,
        uint256 perTxCap,
        uint256 epochCap,
        uint256 nonce,
        uint256 deadline,
        bytes calldata ownerPubkey,
        bytes calldata mlDsaSignature
    ) external nonReentrant {
        if (perTxCap > epochCap) revert InvalidBounds();
        if (permitted && epochCap == 0) revert InvalidBounds();

        bytes32 digest = keccak256(
            abi.encode(
                "SET_TOKEN_COVENANT",
                address(this),
                block.chainid,
                token,
                permitted,
                perTxCap,
                epochCap,
                nonce,
                deadline
            )
        );
        _verifyOwnerPqcOrder("SET_TOKEN_COVENANT", digest, nonce, deadline, ownerPubkey, mlDsaSignature);

        uint256 epochNow = block.timestamp / EPOCH_DURATION;
        TokenCovenant storage cov = tokenCovenants[token];
        if (cov.currentEpoch != epochNow) {
            cov.currentEpoch = epochNow;
            cov.epochSpent = 0;
        }
        cov.permitted = permitted;
        cov.perTxCap = perTxCap;
        cov.epochCap = epochCap;

        emit TokenCovenantUpdated(token, permitted, perTxCap, epochCap);
    }

    /// @notice Authorizes or revokes a target address (and optional selector) via owner ML-DSA-87 signature.
    function setTargetAndSelectorWithPqc(
        address target,
        bool targetAllowed,
        bytes4 selector,
        bool selectorAllowed,
        uint256 nonce,
        uint256 deadline,
        bytes calldata ownerPubkey,
        bytes calldata mlDsaSignature
    ) external nonReentrant {
        if (target == address(0) || target == address(this)) revert InvalidAddress();
        if (
            selectorAllowed &&
            selector != bytes4(0) &&
            (isImmutableBlockedSelector(selector) || blockedSelectors[selector])
        ) {
            revert SelectorBlocked();
        }

        bytes32 digest = keccak256(
            abi.encode(
                "SET_TARGET_POLICY",
                address(this),
                block.chainid,
                target,
                targetAllowed,
                selector,
                selectorAllowed,
                nonce,
                deadline
            )
        );
        _verifyOwnerPqcOrder("SET_TARGET_POLICY", digest, nonce, deadline, ownerPubkey, mlDsaSignature);

        allowedTargets[target] = targetAllowed;
        if (selector != bytes4(0)) {
            allowedTargetSelectors[target][selector] = selectorAllowed;
            emit TargetSelectorUpdated(target, selector, selectorAllowed);
        }
        emit TargetPermissionUpdated(target, targetAllowed);
    }

    /// @notice Renews or rotates the agent controller lease (strictly bounded <= 30 days) via ML-DSA-87 signature.
    function updateAgentLeaseWithPqc(
        address newAgentController,
        uint256 leaseSeconds,
        uint256 newMaxTxPerEpoch,
        uint256 nonce,
        uint256 deadline,
        bytes calldata ownerPubkey,
        bytes calldata mlDsaSignature
    ) external nonReentrant {
        if (newAgentController == address(0)) revert InvalidAddress();
        if (leaseSeconds == 0 || leaseSeconds > MAX_LEASE_TTL) revert LeaseTooLong();
        if (newMaxTxPerEpoch == 0) revert InvalidBounds();

        bytes32 digest = keccak256(
            abi.encode(
                "UPDATE_AGENT_LEASE",
                address(this),
                block.chainid,
                newAgentController,
                leaseSeconds,
                newMaxTxPerEpoch,
                nonce,
                deadline
            )
        );
        _verifyOwnerPqcOrder("UPDATE_AGENT_LEASE", digest, nonce, deadline, ownerPubkey, mlDsaSignature);

        agentController = newAgentController;
        leaseExpiry = block.timestamp + leaseSeconds;
        maxTxPerEpoch = newMaxTxPerEpoch;

        emit AgentLeaseUpdated(newAgentController, leaseExpiry, newMaxTxPerEpoch);
    }

    /// @notice Rotates the authorized owner ML-DSA-87 public key hash, authorized by the current owner's ML-DSA-87 signature.
    /// @dev Compatible whether executed before or after Cosmos MsgRotatePQCKey updates 0x0a02 pqcKeyStatus(owner).
    function rotateOwnerPqcKey(
        bytes calldata newPqcPubkey,
        uint8 scheme,
        bytes calldata currentOwnerPubkey,
        bytes calldata ownerSignature,
        uint64 nonce,
        uint64 deadline
    ) external nonReentrant {
        if (scheme != ML_DSA_87_ALGO_ID) revert UnsupportedPqcScheme();
        if (newPqcPubkey.length != 2592) revert InvalidPqcPublicKey();

        bytes32 newKeyHash = keccak256(newPqcPubkey);
        if (newKeyHash == bytes32(0) || newKeyHash == ownerPqcKeyHash) revert InvalidBounds();

        bytes32 digest = keccak256(
            abi.encode(
                "ROTATE_OWNER_PQC_KEY",
                address(this),
                block.chainid,
                newKeyHash,
                scheme,
                uint256(nonce),
                uint256(deadline)
            )
        );

        if (block.timestamp > uint256(deadline)) revert DeadlineExpired();
        if (uint256(nonce) != pqcNonce) revert InvalidNonce();
        if (keccak256(currentOwnerPubkey) != ownerPqcKeyHash) revert InvalidPqcSignature();

        if (enforceOnChainPqcKeyStatus) {
            (bool registered, uint8 algoId, bytes memory onChainPk, bool proven) =
                IQorePQCKeyStatus(PQC_KEY_STATUS_PRECOMPILE).pqcKeyStatus(owner);
            if (!registered || !proven || algoId != ML_DSA_87_ALGO_ID) {
                revert OwnerPqcKeyNotProven();
            }
            bytes32 onChainHash = keccak256(onChainPk);
            if (onChainHash != ownerPqcKeyHash && onChainHash != newKeyHash) {
                revert OwnerPqcKeyNotProven();
            }
        }

        bytes memory prefixedMessage = buildAuthenticatedMessage("ROTATE_OWNER_PQC_KEY", digest);
        bool ok = IQorePQCVerify(PQC_VERIFY_PRECOMPILE).pqcVerify(
            currentOwnerPubkey,
            ownerSignature,
            prefixedMessage
        );
        if (!ok) revert InvalidPqcSignature();

        pqcNonce = uint256(nonce) + 1;
        bytes32 previousHash = ownerPqcKeyHash;
        ownerPqcKeyHash = newKeyHash;
        emit OwnerPqcKeyRotated(previousHash, newKeyHash, scheme);
    }

    /// @notice Emergency kill-switch callable by ANY relayer carrying a valid owner ML-DSA-87 signature.
    function freezeWithPqcSignature(
        bytes32 receiptCommitment,
        uint256 nonce,
        uint256 deadline,
        bytes calldata ownerPubkey,
        bytes calldata mlDsaSignature
    ) external nonReentrant {
        bytes32 digest = keccak256(
            abi.encode(
                "EMERGENCY_FREEZE",
                address(this),
                block.chainid,
                receiptCommitment,
                nonce,
                deadline
            )
        );
        _verifyOwnerPqcOrder("EMERGENCY_FREEZE", digest, nonce, deadline, ownerPubkey, mlDsaSignature);

        frozen = true;
        lastReceiptCommitment = receiptCommitment;
        emit EmergencyFrozen(msg.sender, true, receiptCommitment);
    }

    /// @notice Owner direct freeze (fast local circuit-breaker).
    function emergencyFreeze() external onlyOwner {
        frozen = true;
        emit EmergencyFrozen(msg.sender, false, bytes32(0));
    }

    /// @notice Unfreezes the vault only with explicit ML-DSA-87 owner re-attestation.
    function unfreezeWithPqcSignature(
        uint256 nonce,
        uint256 deadline,
        bytes calldata ownerPubkey,
        bytes calldata mlDsaSignature
    ) external nonReentrant {
        bytes32 digest = keccak256(
            abi.encode("UNFREEZE_VAULT", address(this), block.chainid, nonce, deadline)
        );
        _verifyOwnerPqcOrder("UNFREEZE_VAULT", digest, nonce, deadline, ownerPubkey, mlDsaSignature);

        frozen = false;
        emit EmergencyUnfrozen(msg.sender);
    }

    /// @notice Executes a bounded native QOR transfer with sealed ML-KEM-1024 flight-recorder commitment.
    function executeNativePayout(
        address payable recipient,
        uint256 amount,
        bytes32 receiptCommitment
    ) external onlyActiveAgent nonReentrant {
        if (recipient == address(0)) revert InvalidAddress();
        if (!allowedTargets[recipient]) revert TargetNotAllowed();
        if (address(this).balance < amount) revert InsufficientVaultBalance();

        _consumeExecutionQuota();
        _consumeTokenQuota(address(0), amount);

        totalExecutions += 1;
        lastReceiptCommitment = receiptCommitment;
        emit CovenantExecutionRecorded(
            totalExecutions,
            msg.sender,
            recipient,
            address(0),
            amount,
            bytes4(0),
            receiptCommitment
        );

        (bool ok, ) = recipient.call{value: amount}("");
        if (!ok) revert ExternalCallFailed();
    }

    /// @notice Executes a bounded ERC-20 payout directly, closing QoreChain's native msg.Value==0 blind spot.
    function executeTokenPayout(
        address token,
        address recipient,
        uint256 amount,
        bytes32 receiptCommitment
    ) external onlyActiveAgent nonReentrant {
        if (token == address(0) || recipient == address(0)) revert InvalidAddress();
        if (!allowedTargets[recipient]) revert TargetNotAllowed();

        _consumeExecutionQuota();
        _consumeTokenQuota(token, amount);

        totalExecutions += 1;
        lastReceiptCommitment = receiptCommitment;
        emit CovenantExecutionRecorded(
            totalExecutions,
            msg.sender,
            recipient,
            token,
            amount,
            bytes4(0xa9059cbb),
            receiptCommitment
        );

        _safeErc20Transfer(token, recipient, amount);
    }

    /// @notice Executes an allowlisted contract call subject to 4-byte selector firewall & native value caps.
    function executeGuardedCall(
        address target,
        uint256 value,
        bytes calldata data,
        bytes32 receiptCommitment
    ) external onlyActiveAgent nonReentrant returns (bytes memory result) {
        if (target == address(0) || target == address(this)) revert InvalidAddress();
        if (data.length > 0 && data.length < 4) revert MalformedCalldata();

        bytes4 selector = bytes4(0);
        if (data.length >= 4) {
            selector = bytes4(data[0:4]);
            if (isImmutableBlockedSelector(selector) || blockedSelectors[selector]) {
                revert SelectorBlocked();
            }
        }

        if (!allowedTargets[target]) revert TargetNotAllowed();
        if (data.length >= 4 && !allowedTargetSelectors[target][selector]) {
            revert SelectorNotAllowed();
        }
        if (address(this).balance < value) revert InsufficientVaultBalance();

        _consumeExecutionQuota();
        if (value > 0) {
            _consumeTokenQuota(address(0), value);
        }

        totalExecutions += 1;
        lastReceiptCommitment = receiptCommitment;
        emit CovenantExecutionRecorded(
            totalExecutions,
            msg.sender,
            target,
            address(0),
            value,
            selector,
            receiptCommitment
        );

        bool ok;
        (ok, result) = target.call{value: value}(data);
        if (!ok) revert ExternalCallFailed();
    }

    function _verifyOwnerPqcOrder(
        string memory actionLabel,
        bytes32 actionDigest,
        uint256 nonce,
        uint256 deadline,
        bytes calldata ownerPubkey,
        bytes calldata mlDsaSignature
    ) internal {
        if (block.timestamp > deadline) revert DeadlineExpired();
        if (nonce != pqcNonce) revert InvalidNonce();
        if (keccak256(ownerPubkey) != ownerPqcKeyHash) revert InvalidPqcSignature();

        if (enforceOnChainPqcKeyStatus) {
            (bool registered, uint8 algoId, bytes memory onChainPk, bool proven) =
                IQorePQCKeyStatus(PQC_KEY_STATUS_PRECOMPILE).pqcKeyStatus(owner);
            if (!registered || !proven || algoId != ML_DSA_87_ALGO_ID) {
                revert OwnerPqcKeyNotProven();
            }
            if (keccak256(onChainPk) != ownerPqcKeyHash) {
                revert OwnerPqcKeyNotProven();
            }
        }

        bytes memory prefixedMessage = buildAuthenticatedMessage(actionLabel, actionDigest);
        bool ok = IQorePQCVerify(PQC_VERIFY_PRECOMPILE).pqcVerify(
            ownerPubkey,
            mlDsaSignature,
            prefixedMessage
        );
        if (!ok) revert InvalidPqcSignature();

        pqcNonce = nonce + 1;
    }

    function _consumeExecutionQuota() internal {
        uint256 epochNow = block.timestamp / EPOCH_DURATION;
        if (epochNow != currentEpoch) {
            currentEpoch = epochNow;
            epochTxCount = 0;
        }
        if (epochTxCount + 1 > maxTxPerEpoch) revert ExceedsTxLimit();
        epochTxCount += 1;
    }

    function _consumeTokenQuota(address token, uint256 amount) internal {
        TokenCovenant storage cov = tokenCovenants[token];
        if (!cov.permitted) revert TokenNotPermitted();
        if (amount > cov.perTxCap) revert ExceedsPerTxCap();

        uint256 epochNow = block.timestamp / EPOCH_DURATION;
        if (cov.currentEpoch != epochNow) {
            cov.currentEpoch = epochNow;
            cov.epochSpent = 0;
        }
        if (cov.epochSpent + amount > cov.epochCap) revert ExceedsEpochCap();
        cov.epochSpent += amount;
    }

    function _safeErc20Transfer(address token, address to, uint256 amount) internal {
        if (token.code.length == 0) revert TokenNotContract();
        (bool ok, bytes memory ret) = token.call(
            abi.encodeWithSelector(bytes4(0xa9059cbb), to, amount)
        );
        if (!ok) revert ExternalCallFailed();
        if (ret.length > 0) {
            if (ret.length < 32 || !abi.decode(ret, (bool))) revert ExternalCallFailed();
        }
    }

    function _toHex20(address addr) internal pure returns (string memory) {
        return _toHexBytes(abi.encodePacked(addr));
    }

    function _toHex32(bytes32 val) internal pure returns (string memory) {
        return _toHexBytes(abi.encodePacked(val));
    }

    function _toHexBytes(bytes memory data) internal pure returns (string memory) {
        bytes memory alphabet = "0123456789abcdef";
        bytes memory str = new bytes(data.length * 2);
        for (uint256 i = 0; i < data.length; i++) {
            str[2 * i] = alphabet[uint8(data[i] >> 4)];
            str[2 * i + 1] = alphabet[uint8(data[i] & 0x0f)];
        }
        return string(str);
    }
}
