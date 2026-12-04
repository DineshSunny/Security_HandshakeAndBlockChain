// SPDX-License-Identifier: MIT
// Author: Dinesh Seveti
pragma solidity 0.8.28;

contract TelemetryAnchor {
    address public immutable publisher = msg.sender;

    struct Commitment {
        bytes32 root;
        uint256 recordCount;
    }

    mapping(uint256 => Commitment) public commitments;

    error PublisherOnly();
    error InvalidCommitment();
    error BatchAlreadyAnchored();

    event BatchAnchored(
        uint256 indexed batchId,
        bytes32 root,
        uint256 recordCount
    );

    function anchor(uint256 batchId, bytes32 root, uint256 recordCount) external {
        if (msg.sender != publisher) revert PublisherOnly();
        if (root == bytes32(0) || recordCount == 0) revert InvalidCommitment();
        if (commitments[batchId].recordCount != 0) revert BatchAlreadyAnchored();

        commitments[batchId] = Commitment(root, recordCount);
        emit BatchAnchored(batchId, root, recordCount);
    }
}