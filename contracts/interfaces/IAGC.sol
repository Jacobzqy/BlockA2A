// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title IAgentGovernanceContract (IAGC)
 * @dev Interface for an Agent Governance Contract.
 *      Manages the lifecycle of Decentralized Identifiers (DIDs),
 *      their associated document hashes, and controller authorization
 *      via BLS multi-signatures.
 */
interface IAGC {
    // --- Events ---

    /**
     * @dev Emitted when a new DID is created.
     * @param DID The Decentralized Identifier (e.g., "did:blocka2a:xxxxx").
     * @param documentHash The initial hash of the DID document.
     * @param controller The address that registered and controls the DID.
     */
    event DIDCreated(
        string indexed DID,
        bytes32 indexed documentHash,
        address indexed controller
    );

    /**
     * @dev Emitted when an existing DID's document hash is updated.
     * @param DID The DID whose document was updated.
     * @param newDocumentHash The new hash of the DID document.
     */
    event DIDDocumentUpdated(
        string indexed DID,
        bytes32 indexed newDocumentHash
    );

    /**
     * @dev Emitted when a DID is revoked.
     * @param DID The DID that was revoked.
     */
    event DIDRevoked(
        string indexed DID
    );

    // --- Functions ---

    function register(
        string        memory DID,
        bytes32       documentHash,
        string memory cid,
        uint8         _requiredSigsForCapUpdate,
        uint256[4]    memory blsPubKey,
        uint256[2]    memory proofSig
    ) external returns (bool success);

    /**
     * @notice Update the document hash of an existing DID.
     *         Requires a BLS aggregated signature over the update payload
     *         and a bitmask of participating controllers.
     * @param DID The DID to update.
     * @param newDocumentHash The new document hash.
     * @param aggSig A single BLS aggregated signature (G1 point) covering ≥ k controllers.
     * @param pksMask A bitmask where each set bit indicates a controller included in aggSig.
     * @return success True if the update was authorized and applied.
     */
    function update(
        string        memory DID,
        bytes32       newDocumentHash,
        uint256[2]    memory aggSig,
        uint8       pksMask
    ) external returns (bool success);

    /**
     * @notice Revoke an existing DID.
     *         Requires a BLS aggregated signature over the revocation payload
     *         and a bitmask of participating controllers.
     * @param DID The DID to revoke.
     * @param aggSig A BLS aggregated signature authorizing revocation.
     * @param pksMask A bitmask where each set bit indicates a controller included in aggSig.
     * @return success True if the revocation was authorized and applied.
     */
    function revoke(
        string        memory DID,
        uint256[2]    memory aggSig,
        uint8       pksMask
    ) external returns (bool success);

    /**
     * @notice Resolve a DID to its current document hash.
     * @param DID The DID to resolve.
     * @return documentHash The current hash of the DID document.
     */
    function resolve(
        string memory DID
    ) external view returns (bytes32 documentHash, string memory cid);

    /**
     * @notice Returns the on-chain controller address bound to a DID.
     */
    function getController(
        string memory DID
    ) external view returns (address controller);

    /**
     * @notice Returns whether a DID is registered and currently active.
     */
    function isActive(
        string memory DID
    ) external view returns (bool active);

    /**
     * @notice Returns the BN256 G2 public key registered for a DID.
     */
    function getBLSPubKey(
        string memory DID
    ) external view returns (uint256[4] memory blsPubKey);
}
