// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

/// @title QoreChain Precompile Interfaces (Diana Testnet / Mainnet Compatible)
/// @notice Lowercase literals per QoreChain Solidity compiler guidelines.
interface IQorePQCVerify {
    function pqcVerify(
        bytes calldata pubkey,
        bytes calldata signature,
        bytes calldata message
    ) external view returns (bool valid);
}

interface IQorePQCKeyStatus {
    function pqcKeyStatus(
        address account
    )
        external
        view
        returns (
            bool registered,
            uint8 algorithmId,
            bytes memory pubkey,
            bool possessionProven
        );
}

interface IQoreConsensus {
    function rlConsensusParams()
        external
        view
        returns (
            uint256 blockTime,
            uint256 baseGasPrice,
            uint256 validatorSetSize,
            uint256 epoch
        );
}
